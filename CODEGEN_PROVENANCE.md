# Generated contract provenance

October 23 source reconciliation preserves the current chat recovery contracts and replaces the permissioned-data API with the exact October 22 upstream corpus. On October 29 the generated tree was re-baselined on the current `mls-codegen`, which now emits the byte and relay codecs that `Scripts/regenerate.py` used to add with regular-expression rewrites (review finding GC-1). On October 30 it was regenerated for the October 29, 2026 Spaces alpha (atproto `5d88b414`), which replaces `com.atproto.simplespace` with the `memberspace`, `managedspace` and `personalspace` policy namespaces. Full generation uses Petrel core and PetrelCatbird overlay sources together; no generated declarations are edited by hand. Local contract checks do not qualify a running host or application.

Current reproduction details are recorded below; historical provenance follows. Commands quoted in the historical records, including sections titled "Canonical command", are what was run at the time. The command under [Canonical regeneration](#canonical-regeneration) supersedes all of them.

## Canonical regeneration

There is one canonical regeneration command: `Scripts/regenerate.py`, run with the `gen-lexicons` binary built from mls-ds `codegen/` (the `mls-codegen` crate). Run it from this repository with `Petrel`, `PetrelCatbird` and `mls-ds` checked out beside it; the script reads `../Petrel/generator/lexicons` and `../PetrelCatbird/lexicons` by default. From the Catbird workspace root, `./scripts/regenerate-atproto-types.sh check` builds the binary and delegates to `Scripts/regenerate.py check`. Use `generate` for an intentional update after checkpointing this repository. Running `mls-codegen` directly into `src/generated` skips allowlist pruning, the namespace gate, and the wrapper’s `rustfmt --edition 2021` step.

The generator must come from mls-ds at or after all three of these generator fixes (mls-ds main `2df124d6` contains them):

- `11abdd83d` ("mls-codegen: inline refs to top-level bytes defs so Jacquard applies serde_bytes_helper"). Fields that refer to a named bytes definition, such as `#artifactHash` or `#identifierBytes`, get the same codec as inline bytes: JSON accepts `$bytes` and DAG-CBOR writes real byte strings.
- `ee9b1686` ("codegen: give schemaless application/json outputs raw-byte codecs"). `labyrinthRelay`, the only such output in this corpus, decodes and encodes the relayed body byte for byte.
- `4f980cb5` ("mls-codegen: Qualify union variants that Jacquard names alike"). Jacquard names a union arm that points at another lexicon's `main` definition after the last NSID segment and does not disambiguate such arms inside one two-segment namespace, so the October 29 `com.atproto.space` policy unions got three variants named `Policy`. The generator now names them `PersonalspacePolicy`, `MemberspacePolicy` and `ManagedspacePolicy`; the serde tags are unchanged.

An older generator omits those codecs or emits the colliding variants, and the script adds none of them. `check` reports the drift, and the `named_bytes_contract` and `labyrinth_relay_contract` tests cover both codecs.

```sh
# From this repository. Checkpoint with jj first: `generate` replaces src/generated.
jj new
cargo build --locked --manifest-path ../mls-ds/Cargo.toml -p mls-codegen --bin gen-lexicons
GEN=../mls-ds/target/debug/gen-lexicons   # or "$CARGO_TARGET_DIR/debug/gen-lexicons"
python3 Scripts/regenerate.py generate --generator "$GEN"
python3 Scripts/regenerate.py check --generator "$GEN"
python3 Scripts/regenerate.py verify-surface
cargo fmt --check
cargo test --locked --features streaming,namespace-atproto-space
cargo clippy --locked --all-targets --all-features
```

`Scripts/regenerate.py` runs the generator over both `--lexdir` inputs into temporary staging so cross-namespace schema references resolve during code generation. Before formatting, it prunes staged output to the compiled allowlist (`ALLOWED_TOP_LEVEL_MODULES`: `app_bsky`, `blue_catbird`, `builder_types`, `com_atproto`, and `site_standard`), removing unwired namespace directories, their root `.rs` files, and the orphaned `lib.rs`. It then gates the `com.atproto.space`, `com.atproto.memberspace`, `com.atproto.managedspace` and `com.atproto.personalspace` modules in `com_atproto.rs` behind the `namespace-atproto-space` feature. The generator has no option to put a module behind a Cargo feature. The wrapper then formats the allowlisted files with `rustfmt --edition 2021` and marks up schema labels, quoted placeholders and example URLs in `///` comments for rustdoc. `generate` then replaces `src/generated` and keeps the previous tree in the temporary directory. `check` compares every pruned generated file, including unexpected stale files, with the committed tree and changes nothing. `verify-surface` runs standalone (and in CI without `gen-lexicons`) to assert that top-level entries in `src/generated/` match `pub mod generated` in `src/lib.rs` and `ALLOWED_TOP_LEVEL_MODULES`.

## Current generation (Atmosphere Groups & MLS Channels Phase 1–4, 2026-12-28)

This single-pass generation adds all Phase 1–4 Atmosphere Groups & MLS Channels
lexicons from PetrelCatbird `33807be74870be675a5a9ab106bb01199f512498`
(`agy/atgrp-w0-lexicons`, 210 overlay lexicon files) on top of Petrel `3.5.0`
(`e3c7df15838a70c047e57b8998be92f7414e4a7b`, 489 core lexicon files), using
`gen-lexicons` built from mls-ds `b5b2de074e4690e70e9c201bca90c55b7ab6c0dd`.

New generated modules:
- `blue_catbird/chat/`: `workspace`, `workspace_config`, `category`, `channels`,
  `channel`, `request_workspace_admission`, `get_ratchet_tree`,
  `get_conversation_roster`, `get_channel_archive_token`.
- `blue_catbird/partridge/`: `channel_keyring`, `era_link`,
  `put_channel_archive_batch`, `get_channel_archive_page`.

Updated modules cover `blue.catbird.chat.{defs,sendMessage,requestLeafRecovery,getConversationState,submitTransition,redeemInviteLink,authFull}`,
`blue.catbird.partridge.{mailbox,conversation}`, and core/circle lexicon updates
between the prior baseline and Petrel `3.5.0` / PetrelCatbird `main` (`bc10a96e`).
`Scripts/regenerate.py check` reproduced all 727 generated files byte for byte.

| Input or output | Files | SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 489 | `c33cfd600a57296544b4627c90bb30dc2c39668f298c7185f69ca5a14fd03b3b` |
| PetrelCatbird `lexicons` | 210 | `ebc155e93f54a0ed791cada1e55c3e29fc0f53e6a2801a5e2596499fa16eb500` |
| `blue.catbird.chat.defs.json` | 1 | `9a3511ca41697819b6000db23e674584375e180708f49f458f7269519f1a44b4` |
| `gen-lexicons` binary | 1 | `202974809b87edbad7b997a2f3edd0cffdc2c362411b34c7c0df8410ee733add` |
| `Scripts/regenerate.py` | 1 | `e0e77dff51dd7b4f7e4de64469583b830fa67d95e9ac3ff37397023baa1df288` |
| Generated tree (`src/generated`) | 727 | `120591db14c71a71401c79320aa62796af2e04588c2c193dc372646fdab69692` |

## Previous generation (device approval limit, 2026-12-27)

Using the same Lexicon corpus and generator inputs as the 2026-12-27 device approval limit generation below, `Scripts/regenerate.py` now prunes staged output to the five compiled modules (`app_bsky`, `blue_catbird`, `builder_types`, `com_atproto`, `site_standard`), reducing `src/generated/` from 706 files to 456 compiled `.rs` files by removing the 250 uncompiled files (`tools_ozone`, `chat_bsky`, `place_stream`, `network_bsky`, `com_germnetwork`, and `src/generated/lib.rs`). All 456 kept files are byte-identical to the 2026-12-27 generation.

To reproduce this projection, use Petrel `75784f9d7a3b1219fb97143b9fca90e3ca1985f4`
and PetrelCatbird `eaa758b614a20cd8ed9e375b6d3b98417f87e9e1` as in the
previous generation. In that overlay, use the updated
`lexicons/blue/catbird/chat/blue.catbird.chat.approveDevice.json` from
[delivery service PR #128](https://github.com/joshlacal/mls-ds/pull/128)
at `a887176175c45f2a55a27521bb87296fa857e48c` under `lexicon/`. This
file is identical to the initial input at `13da32d5ccd50839e935e892c2908c33f84e9554`.
Use the canonical command above with the generator and lockfile from mls-ds
`a385af968f3df4636bda307668f25bc45b0158b9`. Newer core and overlay
snapshots would also change the Bluesky and Circles APIs.

| Input or output | SHA-256 |
| --- | --- |
| `blue.catbird.chat.approveDevice.json` | `42d2c5d03a0aa8baaf472518fe8d3798695c3a8754520427781886d2817fd1a5` |
| `Scripts/regenerate.py` | `1b38b0b806c4d943e1075df856bc24bc31d5c35c58935034506025dd87da9fa0` |
| Generated tree (456 files) | `170c6b8c1e013c92b22a172347b185f86aaa29b7ef1d813020a381af7febaf27` |

## Previous generation (device approval limit, 2026-12-27)

The delivery service can reject a device approval when the account reaches
its active device limit. The generated `ApproveDeviceError` now preserves that
response as `DeviceLimitReached`, including the server's optional message.
Compared with catbird-atproto `0b43830f634b74e1d1bafccdd2c494ba2b736943`,
only `blue_catbird/chat/approve_device.rs` changed among the 706 generated files.

| Input or output | SHA-256 |
| --- | --- |
| `blue.catbird.chat.approveDevice.json` | `42d2c5d03a0aa8baaf472518fe8d3798695c3a8754520427781886d2817fd1a5` |
| `Scripts/regenerate.py` | `e0e77dff51dd7b4f7e4de64469583b830fa67d95e9ac3ff37397023baa1df288` |
| Generated tree | `6093e5fdbd43e1894b74446afb3534c4dd5c4de0799c4cb7a4313460ec2865cd` |

## Previous generation (recovery share verify reads, 2026-12-22)

Petrel `75784f9d7a3b1219fb97143b9fca90e3ca1985f4` and PetrelCatbird
`eaa758b614a20cd8ed9e375b6d3b98417f87e9e1` supply the core and overlay
lexicons, with `gen-lexicons` built from mls-ds
`68dce91e8aacf76437d47b4752adb5c15fc4d3d7`. Before the lexicon change, `check`
with these Petrel and mls-ds revisions differed from the committed tree only in
`blue_catbird/partridge/list_recovery_shares.rs`. Later Petrel revisions add
unrelated `app.bsky` differences, so they are left for a lexicon sync. Adding
`verifyCount` and `lastVerifiedAt` to `listRecoveryShares#shareView` changed
only that file. `check` compared all 706 files.

| Output | SHA-256 |
| --- | --- |
| `Scripts/regenerate.py` | `e0e77dff51dd7b4f7e4de64469583b830fa67d95e9ac3ff37397023baa1df288` |
| Generated tree | `e489c066e2e7b5957db76ba96bc9592a684424b64125f24b767af749f48939b5` |

## Previous generation (rustdoc rendering, 2026-12-11)

Using the generator revision and the two schema revisions recorded below, the unmodified wrapper reproduced all 743 files from December 5. The updated wrapper renders invariant labels such as `[I13]` and quoted record-key or signing-input formats as code. It also makes the sample publication URL clickable.

Nine documentation comment lines changed across six generated files. Every Rust declaration and embedded schema string matched the prior projection. An independent `check` with the same inputs reproduced all 743 files byte for byte.

| Output | SHA-256 |
| --- | --- |
| `Scripts/regenerate.py` | `e0e77dff51dd7b4f7e4de64469583b830fa67d95e9ac3ff37397023baa1df288` |
| Generated tree | `42dc8e5017abc13b0d1b78ff53ba2208c04dbe1fbf8ed0d052987564453fed15` |

The tree digest hashes one line per file in Python `pathlib` sort order. Each line contains the file’s SHA-256, two spaces, its path relative to `src/generated`, and LF.

## Previous generation (deviceAdded push wake, 2026-12-05)

Petrel `5ad521cc156284a82aae1a6617d72954fcc5a53b` and PetrelCatbird `4b1a159d9e403a8d65cbda241533a5218abcb8a8` supply the core and overlay lexicons,
with `gen-lexicons` built from mls-ds `6258b442966cc735597396677880fd944f4032e7`, whose Jacquard dependency now
comes from the joshlacal/jacquard GitHub fork. Before the lexicon change,
`Scripts/regenerate.py check` against PetrelCatbird `main` reproduced all 743
committed files byte for byte, which also closes the earlier pending
regeneration (the `at:space/` description and the `AccountTakedown` overlay
change are both in the tree as the generator emits them). Adding `deviceAdded`
to `blue.catbird.push.deliver#wakePayload.wakeKind` changed only
`blue_catbird/push/deliver.rs`.

| Input | SHA-256 |
| --- | --- |
| `gen-lexicons` binary | `55f7d7f2028e04e91403ad80abaf2909aedb12108cb7d14c16d8a76a14bdf47f` |
| Generator workspace `Cargo.lock` | `47c92e5f9831d3c7803e4852038f25bdb454c5220ad2545b071546e978e25bda` |
| Overlay `blue.catbird.push.deliver.json` | `036a76c7768bebe4a215411d930d48d6b3f83058966180348607bd65b0d97c4c` |
| `Scripts/regenerate.py` | `b20bc29aaf19f0a1e74cba9335bef5e723bf9271a0e1dd15e31dce5b5959baae` |

## Prior generation (deletion evidence and pagination)

Petrel `278bd47fa47a676ce6cc30fd0fc083294fc29e1f` and PetrelCatbird
`322a3302ec5835e45109391c691c114c69bc858b` supply the core and overlay
lexicons. A repeat of the canonical generation compared all 717 files
byte for byte. The optional `getConversationState` input `deletionsAfter`
and output `deletionsCursor` are 64-bit sequence numbers. A deletion retry
can refresh `actorWrite.signedAt` while keeping the original signed
repository record for that operation.

| Input | SHA-256 |
| --- | --- |
| Candidate `gen-lexicons` binary | `c8509ae7f5f5aa32c7b6b5d5f1156e2b2e4ea3a5832af7f2a603b416522b1d83` |
| Generator workspace `Cargo.lock` | `e26a3d7a56fc75e3e20e72f35739d28a8f68b4af9f555577888b53e6d2cc56d7` |
| Overlay `blue.catbird.chat.defs.json` | `331dfccd668b27487571cb9453564f237fccc312d3c365852b5594daad1bcc2b` |
| Overlay `blue.catbird.chat.getConversationState.json` | `473a913f135de6fd3c858d6ec0222a930cc2dbbb128d57200e013da752dbb413` |
| `Scripts/regenerate.py` | `b20bc29aaf19f0a1e74cba9335bef5e723bf9271a0e1dd15e31dce5b5959baae` |

## Prior generation (account-deletion revocationProof, Dec 1 readiness A1 closure)

Regenerated on November 17, 2026 from the candidate's Petrel
`278bd47fa47a676ce6cc30fd0fc083294fc29e1f` and PetrelCatbird
`31c161d22c6b0be185f7b0fe6a4fa98b889f0f0a` workspaces using the canonical
commands above.

The overlay adds optional `accountDeletedEntry.revocationProof` (bytes, length
1–16384) to `blue.catbird.chat.defs.json` so restoring clients can verify a
CARv1 proof of create-only `blue.catbird.chat.deviceRevocation/{actorDeviceId}`
under `#atproto` even after the deleted account's PDS repository is gone.

Reproduction receipts:

- `gen-lexicons` SHA-256: `4bf4dd9c425736b9750380cd8a6924d682467dd3266fc85425913228bda29a65`.
- Generator workspace `Cargo.lock` SHA-256: `e26a3d7a56fc75e3e20e72f35739d28a8f68b4af9f555577888b53e6d2cc56d7`.
- Overlay `blue.catbird.chat.defs.json` SHA-256: `28b7711295ebbd2ae67fc664e0088d5c7db088eca7b54a9d894675c7f35f2b61`.
- `Scripts/regenerate.py` SHA-256: `b20bc29aaf19f0a1e74cba9335bef5e723bf9271a0e1dd15e31dce5b5959baae`.
- Canonical generation/check reproduced all 717 generated files.

## Prior generation (exact deletion body bytes, local readiness candidate)

Regenerated on November 16, 2026 from the candidate's Petrel
`278bd47fa47a676ce6cc30fd0fc083294fc29e1f` and PetrelCatbird
`6d67a76c962d34d586fd4a45d1b7fee0eabaccfe` workspaces using the canonical
commands above. The requested `RUSTUP_TOOLCHAIN=1.99.1` did not override this
Mac's direct stable-toolchain symlinks (Rust/Cargo 1.97.1); selecting another
compiler requires `rustup run`. These are local candidate identities, not a
publication or release qualification.

The overlay already declared optional `accountDeletionActorWrite.payloadBytes`
(bytes, length 2–1024). The prior Rust DTO and embedded schema omitted it,
causing valid stored deletion entries to fail schema-aware read projection.
Regeneration preserves those exact signed HTTP-body bytes without weakening
unknown-field rejection or deletion authorization.

Reproduction receipts:

- `gen-lexicons` SHA-256: `ce9b4689505b14efe9a19301a69917ea97c27b7daa5f63587a294a026b2318a5`.
- Generator workspace `Cargo.lock` SHA-256: `0b148abfd4f7473f6bb9460dd7abfd08ce9377b4d7892dd4422bfd3c2aa016ab`.
- Overlay `blue.catbird.chat.defs.json` SHA-256: `4b941d3a0c0d57c237885fce5ac216a955b41340ab84beb36f0b4a71c164c7f3`.
- `Scripts/regenerate.py` SHA-256: `b20bc29aaf19f0a1e74cba9335bef5e723bf9271a0e1dd15e31dce5b5959baae`.
- Canonical generation/check reproduced all 717 generated files.
- `blue_catbird_chat_surface`: 6 passed; `named_bytes_contract`: 2 passed.

The server's deletion read-path integration tests are the behavioral regression
gate; these generator checks alone do not qualify the server or app binaries.

## Prior generation (account-deleted actor write + recovery-share methods, regenerated 2026-11-16)

This generation keeps the core reference at Petrel
`221c857162e0c90f4453a55ac1a8587da014edf6` (its 471 core lexicon files are
unchanged from `87acd38094470f0629134dc98d602334d3e0f01f`) and moves the
overlay corpus to PetrelCatbird `59117054d8fc309ad07ab33ea05c6ad4abdff05e`
(217 overlay lexicon files). The overlay adds the optional
`actorWrite` (`#accountDeletionActorWrite`) and `keyProof` fields to
`blue.catbird.chat.defs#accountDeletedEntry`, extends the
`#deviceCapability` description, and adds the five private
`blue.catbird.labyrinth` methods `putRecoveryShare`, `getRecoveryShare`,
`deleteRecoveryShare`, `listRecoveryShares` and `listRecoveryShareEvents`.
It used `gen-lexicons` built from mls-ds
`2a70790e126574fa8e40bf03635c60e5c15de536` (`mls-codegen` unchanged since
`3079aca5`). `Scripts/regenerate.py generate` followed by `check`
reproduced all 716 generated Rust files byte for byte. Only
`blue_catbird/chat.rs`, `blue_catbird/labyrinth.rs` and the five new
`blue_catbird/labyrinth/*_recovery_share*.rs` modules changed.

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 471 | `8bf4f0e4ada9249cfbdcd2175d334af8da3b0f047b90d5f3073c7e2b086246d7` |
| PetrelCatbird `lexicons` | 217 | `8a17e1e2174031daadaef5f4c48f9dfb8fade24cf597095d5a6cd26f899521b1` |
| Rust `src/generated` | 716 | `3a68de4b086586a71cea3a02c2eab75c0c98ac93732d9ad1ad9a2d2dd83782ae` |

Key overlay lexicon input hashes:
- `blue.catbird.chat.defs.json`: `81b7cc0835421b583d2449e7f0a8dfe5f647393a353b649a08fe6c1dba9b3cf5`
- `blue.catbird.chat.authFull.json`: `4082c305fd4be83e6f9fce184274f84d2cc7be15f7ee5f5e89955cc0f032ff71`
- `blue.catbird.labyrinth.putRecoveryShare.json`: `45db6411cb87f6337115d0099877564a9643825c46e55122e1572e8e1df2ca5a`

## Previous generation (Wave 2 deviceRevocation + 64-bit Kotlin parity + Spaces Nov-12 convergence, regenerated 2026-11-15)

This generation updates the core reference commit to Petrel
`87acd38094470f0629134dc98d602334d3e0f01f` (471 core lexicon files; complete
64-bit Kotlin `Long` coverage on top of `2912970ccda2579da71c3f7673a8da733b1ac83b`)
and the overlay corpus to PetrelCatbird `fc2896c9d95b1e3e829c1e346bd08c164fa58fdc`
(212 overlay lexicon files: adds append-only signed
`blue.catbird.chat.deviceRevocation` (`B4`) and grants `action: ["create"]` on
`blue.catbird.chat.deviceRevocation` in `blue.catbird.chat.authFull`, alongside
`blue.catbird.chat.approveDevice`, `blue.catbird.labyrinth.deviceDirectory`,
`blue.catbird.labyrinth.mailboxState`, and `blue.catbird.labyrinth.spaceMembership`
from Wave 1b `26380cef`). It used `gen-lexicons` built from mls-ds
`3079aca5b751c3757db3475d82a552a4ec9789b5` (`mls-codegen` unchanged).
`Scripts/regenerate.py generate` followed by `check` reproduced all 711
generated Rust files byte for byte.

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 471 | `8bf4f0e4ada9249cfbdcd2175d334af8da3b0f047b90d5f3073c7e2b086246d7` |
| PetrelCatbird `lexicons` | 212 | `e872a1ed969399c1fb18e9cc7b4c95be06b143276eb628c33e81eea493c5b6b8` |
| Rust `src/generated` | 711 | `9f8d49754929a0dd4e177731b9dfca9cf72b4122e9cf6e29215b84a078dc4c46` |

Key overlay lexicon input hashes:
- `blue.catbird.chat.defs.json`: `b0fe4af17f657647a8e1ceedb7a34765a0c72d514420ce3b153d6ecd11d240ff`
- `blue.catbird.chat.authFull.json`: `4082c305fd4be83e6f9fce184274f84d2cc7be15f7ee5f5e89955cc0f032ff71`
- `blue.catbird.chat.deviceRevocation.json`: `7c6eaa28cf56826d4d858ae8faee63862d4481a9f801ac0a48cc6d18bcd5641e`
- `blue.catbird.chat.createConversation.json`: `57b9564be2fc2039481a9cf68d4e680c3ad6f7ca014e289be2f58e4de16b085a`

## Previous generation (Wave 1 Spaces Nov-12 + Petrel 2.0 + Encrypted Circles convergence, regenerated 2026-11-13)

This generation updates the core corpus to published Petrel
`2912970ccda2579da71c3f7673a8da733b1ac83b` (Petrel 2.0 + November 12, 2026
ATProto Spaces `d4def6e9`, 471 core lexicon files) and the overlay corpus to
PetrelCatbird Wave 1 (`2e7f07a1`, 208 overlay lexicon files: encrypted-Circle
schemas `blue.catbird.circle.encrypted`/`key`/`post`/`getKeys`, `name` ->
`title` across all four Space declarations, `blue.catbird.labyrinth.authorRedaction`
and `#originalSenderArchiveAttestation`, `blue.catbird.chat.authFull` reconciled
to the exact 35 live `blue.catbird.chat.*` RPC endpoints plus create-only
repository permissions on `blue.catbird.chat.device` and
`blue.catbird.labyrinth.mailboxKeys`, `SignedOperationExpired` on
`blue.catbird.chat.createConversation`, and November 12 `authorizeSpaceSync` /
`listWriters` / RFC 9421 `acceptSignature` parameters on
`blue.catbird.chat.relaySpaceCredential` and `blue.catbird.chat.relaySpaceRead`).
It used `gen-lexicons` built from mls-ds `3079aca5b751c3757db3475d82a552a4ec9789b5`
(`mls-codegen` unchanged). `Scripts/regenerate.py generate` followed by `check`
reproduced all 707 generated Rust files byte for byte.

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 471 | `8bf4f0e4ada9249cfbdcd2175d334af8da3b0f047b90d5f3073c7e2b086246d7` |
| PetrelCatbird `lexicons` | 208 | `9a92f47aad03ec507338619f3bfcef2ccf827fbd3cf76facd66b0fab2be88a60` |
| Rust `src/generated` | 707 | `783f72db31c17a9883c68b9f334aa8aa4392f098abe5a790f7113dccfb3d4392` |

Key overlay lexicon input hashes:
- `blue.catbird.chat.defs.json`: `b0fe4af17f657647a8e1ceedb7a34765a0c72d514420ce3b153d6ecd11d240ff`
- `blue.catbird.chat.authFull.json`: `81e4bb8fbe28c3325488a376a4642253156493f94a086a5e832ba84c43a641e3`
- `blue.catbird.chat.createConversation.json`: `57b9564be2fc2039481a9cf68d4e680c3ad6f7ca014e289be2f58e4de16b085a`

## Previous generation (Task 5 receipt projection, regenerated 2026-11-11)

This generation removes the unsupported optional `sequencerReceipt` from
`blue.catbird.chat.defs#accountDeletedEntry`, whose independently verified
`sequencerAuthority` remains required, and adds the separately stored receipt
bytes to `blue.catbird.mlsDS.getConvoEvents#convoEventEntry`.
It used mls-ds `3079aca5b751c3757db3475d82a552a4ec9789b5`, whose `mls-codegen`
sources are unchanged by this projection, Petrel core
`f381cb844d33d76ad7ca948698480d381712304b` plus Kotlin-only generator patch
`887b522a18949dda322ef9c3f0119ab52b95c2eb`, and the canonical
PetrelCatbird Task 5 working-copy lexicon. `Scripts/regenerate.py generate`
followed by `check` reproduced all 671 generated files byte for byte.

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 203 | `57a924bfa5384e5a6d1440b87a8d61d5ebf501de5f01d7f195db5f1b6bd68e58` |
| Rust `src/generated` | 671 | `7951c1e02876f4f0ddb4e5309ef1262812d1fc2547be411e416299b0e08b5fca` |

The canonical `blue.catbird.chat.defs.json` input is SHA-256
`b0fe4af17f657647a8e1ceedb7a34765a0c72d514420ce3b153d6ecd11d240ff`.

## Previous generation (R4 signed leaf-recovery request, regenerated 2026-11-07)

This generation adds the optional `signedRequest` (a `#signedLeafRecoveryRequest`, the requester device's exact signed `requestLeafRecovery`) to `blue.catbird.chat.defs#leafRecoveryView`. Only `blue_catbird/chat.rs` changes: the `LeafRecoveryView::signed_request` field with its doc comment, the builder slot and setters, and the embedded lexicon document. It used PetrelCatbird commit `e782e46ca8489c881517186fe0bf1a9c35c99634` (tree `d9a3c6cfc19c439435332b7d85c8ff80e5edb3af`; 203-file overlay; `blue.catbird.chat.defs.json` SHA-256 `cf931d0fda7b68082f7f0ac9105dd62122692ee35afbf0ddf7eb2d134340f848`) and Petrel `f381cb844d33d76ad7ca948698480d381712304b` (tree `6768ba98ed5076fe23141983a1f9b8011dbc7e85`; 441-file core lexicon corpus), with no generated declaration edited by hand. The generator files are unchanged.

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `d6f5ac1b5ceb09d10910c0d85ebb287aaf94766b0a4311c07bba54697ddc579f` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `5e5a2cfe6135717238e57634e24a451b0efd0b1b777945ea27e9995a0befec7b` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 203 | `838a01b33cc249e42a19ecc028fe5a5d34abab56789d497bf95df7a4c73905bd` |
| Rust `src/generated` | 671 | `57f2de7eb24cbf678c963722ef31329daf55608106e3ebcfada8fefdef7d3789` |

`Scripts/regenerate.py check` verified all 671 generated files against that corpus.

## Previous generation (seed 2323 signed send counter, regenerated 2026-11-07)

This generation adds the required signed `sendCounter` to `blue.catbird.chat.defs#applicationSendBody` and the `StaleSend` error to `blue.catbird.chat.sendMessage`. Only `blue_catbird/chat.rs` (`ApplicationSendBody` field, builder state and doc comment) and `blue_catbird/chat/send_message.rs` (`StaleSend` error variant) change. It used PetrelCatbird provisional commit `e4227af68226a61a4cae7478496d1a7b930f28f6` (tree `2ce27d72e2a84fd363cba629d2847a3f32921743`; 203-file overlay; `blue.catbird.chat.defs.json` SHA-256 `1c21d1b04555c800a0491e997b74e3185520b0634362e68a2a27e6b8babdb075`) and Petrel `f381cb844d33d76ad7ca948698480d381712304b` (tree `6768ba98ed5076fe23141983a1f9b8011dbc7e85`; 441-file core lexicon corpus), with no generated declaration edited by hand. The generator files are unchanged, and `Scripts/regenerate.py check` reproduced all 671 files byte for byte.

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `d6f5ac1b5ceb09d10910c0d85ebb287aaf94766b0a4311c07bba54697ddc579f` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `5e5a2cfe6135717238e57634e24a451b0efd0b1b777945ea27e9995a0befec7b` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 203 | `c63561fc8365361d47c8ed9caba4b353885b737ccd3af8082fec2ca4f7d42c0e` |
| Rust `src/generated` | 671 | `a2148dd38c8ee16b6db83ebbb54029ba58565516cf80c04fef38e819bbc376c3` |

`Scripts/regenerate.py check` verified all 671 generated files against that corpus.

## Previous generation (direct-request sender attestation, regenerated 2026-11-06)

This generation carries the original sender's signed archive attestation in `applicationAad` and makes that attestation mandatory in `directRequestPublicationBody`. The final round-trip check used PetrelCatbird `1193ac5fdcff9a4c283704d649cdc3a6663fb8bf` (tree `805b46db728734f92942029d03044d337533ccda`; 203-file overlay; `blue.catbird.chat.defs.json` SHA-256 `3764fc1be74a50e72ca9201eb2793357aaec3b27a7024a3e97e1d9e33ef7aab6`) and Petrel `f381cb844d33d76ad7ca948698480d381712304b` (tree `6768ba98ed5076fe23141983a1f9b8011dbc7e85`; 441-file core lexicon corpus), with no generated declaration edited by hand. Their lexicon bytes are unchanged from the original generation, and `Scripts/regenerate.py check` reproduced all 671 files byte for byte.

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `d6f5ac1b5ceb09d10910c0d85ebb287aaf94766b0a4311c07bba54697ddc579f` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `5e5a2cfe6135717238e57634e24a451b0efd0b1b777945ea27e9995a0befec7b` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 203 | `0ee8827e7e119760cca7e34ad8b788ad572f2b02b8346da2ca1041c89c73e064` |
| Rust `src/generated` | 671 | `c2329a7c00600a04dc95f050ee44bbb2f960c8e9492d232516ab49cfaff38b1b` |

`Scripts/regenerate.py check` verified all 671 generated files against that corpus.

## Previous generation (Stress Fix R3 recovery format, regenerated 2026-11-06)

This generation takes the clean-slate `blue.catbird.labyrinth.virtualDevice` format to version 2: `formatVersion` is required and `encryptedMailboxRootSalt` is removed. Swift, Kotlin and Rust were regenerated from PetrelCatbird provisional commit `81fe7e2af79695c5525332bf80893f1e176c3302` (tree `a0b06255ddd939ce2c32cc5c0ce6b814dab1595c`; 203-file overlay), with no generated declaration edited by hand. Petrel `generator/lexicons` (441 files) and the Rust generator are unchanged from the previous generation.

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `d6f5ac1b5ceb09d10910c0d85ebb287aaf94766b0a4311c07bba54697ddc579f` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `5e5a2cfe6135717238e57634e24a451b0efd0b1b777945ea27e9995a0befec7b` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 203 | `8c75360d75d9140628e42a6a59c67bf1b1b092f90b315dc5b755ab5f0b431655` |
| Rust `src/generated` | 671 | `8d0a04da4d317c877160dc0ede57b37d533ff3d430967e14c7a1fed6acdae52b` |

`Scripts/regenerate.py check` verified all 671 generated files against that corpus.

## Previous generation (PetrelCatbird `getMailboxKeysRecord`, regenerated 2026-11-04)

This generation adds the canonical fixed `blue.catbird.labyrinth.getMailboxKeysRecord` query used by an authenticated home service to resolve and read one peer public `blue.catbird.labyrinth.mailboxKeys` record by DID and rkey. The schema declares the typed URI/CID/value response and `RecordNotFound`, `UpstreamError` and `RelayUnavailable`; it accepts no caller-selected URL, collection, headers or token. Swift, Kotlin and Rust were regenerated from PetrelCatbird provisional commit `464eef2d5a6d4c95305372e49fb7620d180cf257` (tree `28c8e2681ddf35402f1f8d4638a4e161172cbcec`; 203-file overlay), with no generated declaration edited by hand. `Petrel` `generator/lexicons` (441 files) is unchanged from the previous generation. The Rust generator and locked graph come from mls-ds commit `942acb2800a37f9582dbf01af9f4c8aaff4f137c`; their exact file hashes are recorded below. Rust 1.97.1, rustfmt 1.9.0.

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `d6f5ac1b5ceb09d10910c0d85ebb287aaf94766b0a4311c07bba54697ddc579f` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `5e5a2cfe6135717238e57634e24a451b0efd0b1b777945ea27e9995a0befec7b` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 203 | `0c2279e2df29fd8094608308ac4a4cca3637f9ebb0d20a223c81aeb697b6c978` |
| Rust `src/generated` | 671 | `dca5fbfa96e47d3e858e9154372e650a40cc34bf61cc088f39375e1f223853b7` |

`python3 Scripts/regenerate.py generate` emitted all 671 Rust files from that corpus.

## Previous generation (PetrelCatbird `relaySpaceCredential` `86add83c`, regenerated 2026-11-04)

This generation picks up one PetrelCatbird schema change, provisional commit `86add83cb0eea76a0e940e8729caccb9b0eca25e` (tree `7ef1b2f462578e3d660a9cb9dd82ff1c522f0438`, on top of `0f4f58a2`): in `blue.catbird.chat.relaySpaceCredential.json` (SHA-256 `00d3d262c541984effb951fc8087b93eec2e8e89ab87538e75ec43b5a505135d`, byte-identical to the mls-ds `lexicon/` mirror), `cnfKey` is now required and the `authorityDid`, `space`, `delegationToken` and `cnfKey` descriptions are rewritten. Only `blue_catbird/chat/relay_space_credential.rs` changes: `cnf_key` becomes a required `S` (no `skip_serializing_if`), its builder gains a `CnfKey` state, and the four doc comments follow the schema. `Petrel` `generator/lexicons` (`08508fb9`, 441 files) and the generator are unchanged from the previous generation: mls-ds `codegen/` is the bookmark's `d5f6993c` plus one clippy-only rewrite, carried in mls-ds's Task 4 R1 provisional commit (file hashes below). Rust 1.97.1, rustfmt 1.9.0.

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `d6f5ac1b5ceb09d10910c0d85ebb287aaf94766b0a4311c07bba54697ddc579f` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `5e5a2cfe6135717238e57634e24a451b0efd0b1b777945ea27e9995a0befec7b` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 202 | `2d25b5b726acc70af4e76bf3f9adc385492e00a0701334d554e82b7c06f02c49` |
| Rust `src/generated` | 670 | `0cf909cdcfddd1f7c11a10b7f87eabad1949f1d1de06e9586a7ad7e68160acf0` |

`Scripts/regenerate.py check` verified all 670 generated files against that corpus.

## Previous generation (PetrelCatbird chat lexicon `0f4f58a2`, regenerated 2026-11-04)

This generation picks up the `blue.catbird.chat` changes in PetrelCatbird through provisional commit `0f4f58a27d161c35cf7dcc1072a570660a7fbb0f` (tree `5173d7d9679b13d8e40316e050fb2394c8f0d956`; `blue.catbird.chat.defs.json` SHA-256 `eb3af0eb332f4ea28d99b97f83aface8e7409d456b69be0d19b4bcb9f108c8ad`): `getConversationState.accountDeletions` (signed account-deletion evidence, `c517b5db`) and the optional `directRequestEntry.signedRequest` with `payloadPruned` for pruned C33 openings (`0f4f58a2`). `Petrel` `generator/lexicons` (`08508fb9`, 441 files) is unchanged. The generator is the mls-ds `codegen/` working copy over `d5f6993c`, whose only change rewrites one `filter_map(… .then(…))` as `filter(…).map(…)` for clippy; the emitted files are unchanged by it.

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `d6f5ac1b5ceb09d10910c0d85ebb287aaf94766b0a4311c07bba54697ddc579f` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `5e5a2cfe6135717238e57634e24a451b0efd0b1b777945ea27e9995a0befec7b` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 202 | `8d75474fecaa56899dafc774b267c85486735ad93f6b4ddbd06c12762dca6302` |
| Rust `src/generated` | 670 | `de0b06b9de519600c45735c771d7f49944ccadd18b1612bf152c9fc9bac54789` |

`Scripts/regenerate.py check` verified all 670 generated files against that corpus.

## Previous generation (Clean-slate + Community Intelligence & Onboarding lexicons, regenerated 2026-11-01)

This generation combines the clean-slate `blue.catbird.mlsChat.*` overlay with the 8 `blue.catbird.intel.*` (`defs`, `listCommunities`, `getCommunity`) and `blue.catbird.onboarding.*` (`defs`, `getCatalog`, `getCalibrationSwipes`, `previewTimeline`, `solveBundle`) schemas from `PetrelCatbird` on top of the October 29 Spaces alpha `Petrel` corpus. `Petrel` `generator/lexicons` (`92b05b81`, 441 files) and the `mls-ds` `codegen/` generator (`2df124d6`) are unchanged.

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 202 | `4fa7a1d14c3f89ff25ddd147d6e8b746c753bd04fd74bf5900ecacb335d2dadf` |
| Rust `src/generated` | 670 | `94a67cc19d7972b940498609315c61aa17f2a428de78dcee1984638c53390697` |

`Scripts/regenerate.py check` verified all 670 generated files.

## Previous generation (October 29 Spaces alpha, regenerated 2026-10-30)

The lexicon corpus is Petrel `generator/lexicons` at `92b05b81966c07a2a7d3d96a68f9230dd7787c5d` (bookmark `claude/spaces-oct29-20261030`, merged as Petrel main `e5b6039b`, PR #36; lexicons identical). Its `com/atproto/{space,memberspace,managedspace,personalspace}` lexicons are JSON-equal to atproto `5d88b414` (npm `0.0.0-spaces-alpha-20261029171913`), and `com/atproto/simplespace` is gone. PetrelCatbird `lexicons` is unchanged from the previous generation (its tree at `3208d02e38e9b7b176d8c2cf46d1e92feb555974` has the same aggregate as `8672c80f`).

The generator is mls-ds `codegen/` at `4f980cb51c8a9826c03eba4341db97d68091d567` (bookmark `claude/spaces-oct29-codegen-20261030`, merged as mls-ds main `2df124d6`, PR #63; `codegen/` and `Cargo.lock` identical), which is `f8c711a5` (`codex/spaces-release-20261023`) plus the union-variant fix above. Its `codegen/src/main.rs` before that fix is byte-identical to `63e696dc`. It was built with mls-ds's locked Cargo graph and Jacquard `3287244a99262a361bd32873a871982da0a76c40` (0.13.0), using Rust 1.97.1 and rustfmt 1.9.0 (edition 2021).

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `25f91cc12a6e1e42e77078fb171f6a3521a108cc82b9b95411c2e8ee853e56d8` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `d47a7f3031a614e13e7a576f94203e4fa39aebaba2a94af628879514e16c4050` |

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 441 | `a5c5fbc0a9c38ceb74192fa0aea31d93f73e381b3ddb02e55d73fef7f94e975d` |
| PetrelCatbird `lexicons` | 189 | `a627cf74bcf876c954f79cbc4b3cab6618a1eed2401385655310575bf63e853f` |
| Rust `src/generated` | 656 | `fa30c62726693ae02f750855015f51ea9667620c6ebc1b6adbefac2c81482320` |

The aggregates use the method described under the previous generation below.

### Change from the 2026-10-29 tree

Only the Spaces modules behind `namespace-atproto-space` change (25 paths, 2,399 lines added, 1,028 removed); every other generated file is byte-identical:

- `com_atproto/simplespace.rs` (the old policy defs) is removed. Its methods moved: `create_space`, `update_space`, `get_space` and `delete_space` to `com_atproto/space/`; `put_member`, `remove_member` and `list_members` to `com_atproto/memberspace/`; `check_user_access` to `com_atproto/managedspace/`.
- New policy types: `space::policy` (the published `com.atproto.space.policy` record), `memberspace::policy`, `memberspace::member` (the published member record), `managedspace::policy` and `personalspace::policy`. `createSpace`, `updateSpace`, `getSpace` and the policy record carry a `policy` union over the three policy types.
- New `com.atproto.space` methods: `clearRecords`, `removeWriter`, `importRepo`, `exportSpaceMeta` and `importSpaceMeta`.
- `space/get_space_credential.rs` changes only its `SpaceNotFound` description.

This is a breaking API change for Rust consumers that enable `namespace-atproto-space`. `catbird-mls` and `mls-ds` do not enable it. `nest/circle-appview` does; nest main (`035badce`, PR #26) pins `f40e8795`, whose tree is identical to this generation, and uses the `memberspace` and `managedspace` policy types instead of `com_atproto::simplespace`.

Verification on 2026-10-30 (macOS, Rust 1.97.1, rustfmt 1.9.0, Python 3.15.0):
`generate` wrote 656 files and renamed 12 colliding union variants (three in
each of `create_space`, `update_space`, `get_space` and `space::policy`). A
second run with `check` printed `Roundtrip verified: 656 generated files`.
`cargo fmt --check` passed. `cargo build --locked` passed with default
features, `--no-default-features`, `--features namespace-site-standard` and
`--all-features`. `cargo test --locked --features streaming,namespace-atproto-space`
passed 48 tests with 0 failures (20 in `com_atproto_space_surface`), and
`cargo test --locked` with default features passed 28.
`cargo clippy --locked --all-targets --all-features` exited 0 with the same 18
warnings in generated code as before (16 `len_zero`, 2 `result_large_err`).
`catbird-mls` (`cargo check --locked --lib`, path dependency on this tree)
compiled. These are local contract checks; they do not qualify a running host
or application.

## Previous generation (re-baselined 2026-10-29)

The generator is mls-ds `codegen/` at `63e696dc302b0f9454bf356ba0454ff5859691cf` (bookmark `codex/spaces-release-20261023`, mls-ds PR #62), which contains `11abdd83d` and `ee9b1686`. It was built with mls-ds's locked Cargo graph and Jacquard `3287244a99262a361bd32873a871982da0a76c40` (0.13.0, the same pin as this crate), using Rust 1.97.1 and rustfmt 1.9.0 (edition 2021).

| Generator file | SHA-256 |
| --- | --- |
| mls-ds `codegen/src/main.rs` | `8206a05d17053ce5eabe91e88fa08cee320627eaa340e260df713548e4ab7e17` |
| mls-ds `codegen/Cargo.toml` | `5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6` |
| mls-ds `Cargo.lock` | `137e23181784c9613b22eda115b78581c354f30b4fd734630ad778225112ab98` |

The lexicon corpus is unchanged from the October 22 alpha regeneration below. That is Petrel `generator/lexicons` at `4037e7760e2d1bb71db9a6cfdd0cd4134d4dd3bc`, whose lexicons are identical to the runtime pin `e115236537041a900ec971be05185a70cca73e8a`, and PetrelCatbird `lexicons` at `8672c80ffeb3b9cfbdb6bd98f66efa09b13fe0db`.

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 432 | `dda23340246bae282db0282257a03d016108b71f673bf6384c96e7528f07ecb6` |
| PetrelCatbird `lexicons` | 189 | `a627cf74bcf876c954f79cbc4b3cab6618a1eed2401385655310575bf63e853f` |
| Rust `src/generated` | 644 | `658975648f2676238891e66fbbf6def4f547023ed847736f2bd54b583b462481` |

Each aggregate is the SHA-256 of one line per file, written as the file's SHA-256, two spaces, its path relative to the directory, and LF. The lines are concatenated in Python `pathlib` sort order, which `Scripts/regenerate.py` also uses. That order compares paths one component at a time, so `com_atproto/...` sorts before `com_atproto.rs`. A byte-order sort of the path strings, such as `LC_ALL=C sort`, puts those the other way round and gives a different value for `src/generated`. Sorting whole lines, which sorts by hash, does not reproduce these values either. This command reproduces all three:

```sh
python3 -c 'import hashlib,pathlib,sys; r=pathlib.Path(sys.argv[1]); print(hashlib.sha256("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(r)}\n" for p in sorted(r.rglob("*")) if p.is_file()).encode()).hexdigest())' src/generated
```

### Change from the 2026-10-23 tree

The 2026-10-23 tree (`e7ff2a3b`, aggregate `ddaae592e19921ce41b3e5153b93b38de9f1d69f66cb1fffacfbd2e9b7e7f5d8`) came from an older `mls-codegen` with `main.rs` SHA-256 `f2d5432492f4675319a1209730ef43c4375e98e41c385c3ee929e0e50305f452`. Two regex rewrites in the script were applied on top. One added serde byte codecs to 73 fields typed by named bytes aliases; the other added the raw `labyrinthRelay` codec. The current generator does both, so the rewrites are gone. 643 of the 644 files are byte-identical, including `blue_catbird/labyrinth/labyrinth_relay.rs`, where the generator's codec equals the old rewrite. Only `blue_catbird/chat.rs` changes (499 lines added, 548 removed):

- 73 fields, with their 73 builder-state fields and 73 builder setters, are spelled `jacquard_common::deps::bytes::Bytes` instead of the `ArtifactHash` or `IdentifierBytes` alias. Both aliases are still generated as type aliases of `Bytes`, so the Rust types are identical. The serde byte-codec attributes are unchanged: the file has 149 `jacquard_common::serde_bytes_helper` and 2 `jacquard_common::opt_serde_bytes_helper` uses before and after.
- 24 `IdentifierBytes` fields regain the doc comment from `#identifierBytes`.
- In the embedded `blue.catbird.chat.defs` lexicon document, those 73 properties are inline `bytes` with the same 32- or 16-byte length bounds instead of `#artifactHash` or `#identifierBytes` refs.

The wire format is unchanged. `named_bytes_contract` covers JSON `$bytes` and DAG-CBOR byte strings for named and direct bytes; `labyrinth_relay_contract` covers the raw relay body. `com_atproto_space_surface` and `conversation_space_contract` exercise the Space wire shapes. These local contract checks do not qualify runtime authentication, migration, device rendering, or production interoperability.

Verification on 2026-10-29 (macOS, Rust 1.97.1, rustfmt 1.9.0, Python 3.15.0):
`generate` wrote 644 files, and the resulting diff is identical to the one an
earlier trial run of the same generator produced. A second run with `check`
printed `Roundtrip verified: 644 generated files`. `cargo fmt --check` passed.
`cargo build --locked` passed with default features and with `--all-features`.
`cargo test --locked --features streaming,namespace-atproto-space` passed 44
tests with 0 failures. `cargo clippy --locked --all-targets --all-features`
exited 0 with the same 18 warnings in generated code as the 2026-10-23 tree:
16 `len_zero` and 2 `result_large_err`, in the same files.

The generated module allows Clippy's `absurd_extreme_comparisons` lint because
Jacquard emits a literal `usize < 0` check for schema `minLength: 0`. This is
a redundant false condition, not a weakened field validator; handwritten code
does not inherit this generated-module-only allowance.

## October 22 alpha regeneration (2026-10-23)

The reviewed upstream is `bluesky-social/atproto` commit
`ac0c9f15392f6f0298d71dc52aa88c05036150be`, snapshot
`0.0.0-spaces-alpha-20261022141228`. Its source archive SHA-256 is
`eae029a70a3adf0f7d6241814d5a91d55bf6768e8f4cd00196870c911df57eb5`.
Petrel's `generator/provenance/spaces.json` records all 30 exact schema bytes;
`Scripts/space_lexicon_provenance.py verify --archive ARCHIVE` checks both the
complete alpha namespace inventory and archive provenance.

This generation reconciles Rust parent revisions
`142e1d96880afdc4c207a54020648dcb9695d771` and
`8bab4018ba20ff0342edf2ec8922304e5dd2cdbc`. Private input retains the newer chat
security contracts, Labyrinth history, and immutable conversation-Space
placement/generation contract, current authority policy lookup, permanent generation deletion, and complete-redaction item counts (schema revision
`1c8f6139781f51764c4829cdcb66c273ef7f787c`). The corpus fingerprints are
the ones in the current table above. The output of this generation was
superseded on 2026-10-29:

| Input/output | Files | Aggregate SHA-256 |
| --- | ---: | --- |
| Petrel `generator/lexicons` | 432 | `dda23340246bae282db0282257a03d016108b71f673bf6384c96e7528f07ecb6` |
| PetrelCatbird `lexicons` | 189 | `a627cf74bcf876c954f79cbc4b3cab6618a1eed2401385655310575bf63e853f` |
| Rust `src/generated` (superseded) | 644 | `ddaae592e19921ce41b3e5153b93b38de9f1d69f66cb1fffacfbd2e9b7e7f5d8` |

That tree was built with `gen-lexicons` from mls-ds `codegen/` whose
`main.rs` had SHA-256
`f2d5432492f4675319a1209730ef43c4375e98e41c385c3ee929e0e50305f452` and whose
Cargo manifest had SHA-256
`5d8756af56b27bfe9039c576e416f4652936fd1af4e84a996b278dfa251506b6`, with
Jacquard `3287244a99262a361bd32873a871982da0a76c40` (0.13.0), Rust 1.97.1
and rustfmt 1.9.0. At that time `Scripts/regenerate.py` also rewrote the
generated output. It added byte-codec annotations to the 73 fields typed by
named bytes aliases, because that generator annotated inline bytes but not
named bytes refs, and it added the raw-body `labyrinthRelay` codec. Both
rewrites were removed with the 2026-10-29 re-baseline.

The terminal-deletion contract also declares `SpaceDeleted` for `findMeks` and
`getAttachmentBlob`. A deleted conversation storage generation returns no data;
callers must not rebind or fall back to another placement. The overlay merges
current main `3dc8b613abbab900f650f7e1a4e42884cc42b0e1` while retaining all 48
main-only source changes plus the newer chat security definitions.

## Historical October chat provenance

# Generated Rust lexicon provenance

This record covers `src/generated/blue_catbird/chat.rs` at
`8d0026d4c1423b23d2def751fc88b36c3a1b949c`.

## Canonical command

Run from the `Catbird+Petrel` workspace root, after checkpointing the
`catbird-atproto` working copy with jj:

```sh
cargo run --manifest-path mls-ds/Cargo.toml -p mls-codegen -- \
  --lexdir Petrel/generator/lexicons \
  --lexdir PetrelCatbird/lexicons \
  --outdir catbird-atproto/src/generated
find catbird-atproto/src/generated -name '*.rs' -print0 | xargs -0 rustfmt
```

The command is the repository-authoritative Jacquard path documented in
`catbird-atproto/CLAUDE.md`; `mls-codegen` invokes Jacquard 0.12.1 and applies
the generated-file lint normalization.

## Pinned inputs and hashes

The clean-room reproduction used these exact jj commit IDs:

| Input | Revision |
| --- | --- |
| `Petrel/generator/lexicons` | `b59b3d457d2c4796df27c58740a2528f1dd2bfa0` |
| `PetrelCatbird/lexicons` | `8ec8acaa1137b68b57b78ebfaea9404d5923305b` |
| `mls-ds/codegen` | `00c16517d4e3032afa677310549f7660d07f7b78` |

The source revision is a local jj commit which is not exported as a Git
object. Its deterministic content-record hashes are SHA-256 over sorted lines
of `SHA256(file-bytes)  path`; the specific schema blob is hashed directly:

```text
PetrelCatbird/lexicons tree:                 e06f60133a21eb6d1b0c147e227e7c39e1bae362730895e83c87ea3a529192ba
PetrelCatbird blue.catbird.chat subset:      fa43ff27373981c23f23360c17c249526a1baeaedac68a6fa761e812ef41e054
blue.catbird.chat.defs.json blob (SHA-256):  88fb17ca9ca2bcc605c22123ba3ae801b2baf1f725afe85934680b5cd2f66c7a
```

The regenerated `src/generated/blue_catbird/chat.rs` is byte-identical to
the committed file:

```text
ae514c3c58f1cc2712cdc2d0821d083023757883f409266bfe9560295fcbda56
```

The full generated directory is intentionally not claimed byte-identical in
this check: the pinned source corpus has unrelated changes in other
namespaces. No generated file was hand-edited and no lexicon semantics were
changed for this provenance repair.

## Task 0A / Finding 6: `com.atproto.space` v2 SignedCommit surface

This record covers `src/generated/com_atproto/space.rs` and `src/generated/com_atproto/space/`
at `catbird-atproto` revision `urpktszl` (`8bf6222d`, review baseline `edd245fc`), with initial generation performed at `3c0262dc`.

### Canonical generation command

Scoped generation using `jacquard-codegen` from `jacquard-lexgen` (Jacquard 0.13.0 / `3287244a99262a361bd32873a871982da0a76c40`):

```sh
cargo run --manifest-path jacquard/Cargo.toml -p jacquard-lexgen --bin jacquard-codegen -- \
  --macro \
  -i Petrel/generator/lexicons/com/atproto/space \
  -o catbird-atproto/src/generated
find catbird-atproto/src/generated/com_atproto/space* -name '*.rs' -print0 | xargs -0 rustfmt
```

### Pinned inputs and deterministic hashes

#### 1. Initial Generation Point

| Input | Revision / Path | SHA-256 |
| --- | --- | --- |
| `Petrel/generator/lexicons/com/atproto/space/defs.json` | `quurkpuz` (`b409d73d`) | `a81cdee945eebe4117f2b74d51a4298f0d5c47675412ec6f95944d99cf67291d` |
| `Petrel/generator/lexicons/com/atproto/space` (tree) | `quurkpuz` (`b409d73d`) | `99dac4a569e6632a295a486b155a673e343f6774c9e99d12a977518209a5bafa` |
| `jacquard` (repo/api/lexgen) | `vkylwwum` (`8d85e730`) (parent `3287244a`) | `3287244a99262a361bd32873a871982da0a76c40` |
| `catbird-atproto` | `urpktszl` (`3c0262dc`) | — |
| Protocol `.pin` | `89deb9faca20e56fa2a262fe9746ed52bc1095ba` | — |

#### 2. Current Immutable Verification Contract & Fixtures (Round 5 / Final Fix Round)

| Repository / Artifact | Revision / Path | SHA-256 |
| --- | --- | --- |
| `catbird-atproto` | `urpktszl` (`8bf6222d`, baseline `edd245fc`) | — |
| `Petrel` | `quurkpuz` (`10180663`, baseline `2a427363`) | — |
| `jacquard` | `vkylwwum` (`970d672a`, baseline `0280b77c`) (parent `3287244a`) | `3287244a99262a361bd32873a871982da0a76c40` |
| `Petrel/generator/lexicons/com/atproto/space/defs.json` | `10180663` | `a81cdee945eebe4117f2b74d51a4298f0d5c47675412ec6f95944d99cf67291d` |
| Portable Vector Fixture (`commit_v2_vectors.json`) | `tests/fixtures/commit_v2_vectors.json` | `85c60d19154ed59f3d3b06aa80a3738c32e72baecd82de15bf48baabc6f5bede` |

### Output artifact digest

```text
catbird-atproto/src/generated/com_atproto/space.rs (SHA-256): bcbc7db4cd1a550883a97e641b5c334d923b62f3b231d47fa4e3af68645963a8
jacquard-api/src/com_atproto/space.rs (SHA-256):              bcbc7db4cd1a550883a97e641b5c334d923b62f3b231d47fa4e3af68645963a8
```

The generated `SignedCommit` types in `catbird-atproto` and `jacquard-api` are byte-identical.

### Contract & Verification Rules

1. **Wire rule:** `SignedCommit` requires only `ver`, `rev`, `hash`, and `sig` on the wire so legacy v1 payloads deserialize; all v2 transition fields (`did`, `space`, `prevRev`, `prevHash`, `path`, `action`, action-appropriate `cid`/`prevCid`, and `val` digest) are required by all v2 signers and verifiers.
2. **Verification policy / fail closed default:** Generic verifiers default to `CommitVerificationPolicy::StrictV2` which fails closed on v1 commits. Bounded migration requires caller-selected `DualReadWithCutoff { cutoff_rev }` or explicit `ExplicitMigrationPermitV1`. Acceptance of v1 cannot be perpetual or unconfigured.
3. **Omission tests:** Missing or illegal fields across create/update/delete actions cause deterministic verification failures dynamically tested against canonical omission vector descriptors.
4. **Generic CAR fail-closed:** `PermissionedCar::validate` fails closed on untrusted v2 commits; caller-supplied trusted context is verified via `validate_v2` or `validate_with_policy`.
5. **Portable cross-boundary vectors:** Canonical fixed literal vectors for transcripts, curves (Ed25519, NIST P-256, Secp256k1), CBOR, and omission vectors are published as self-contained fixtures in `catbird-atproto/tests/fixtures/commit_v2_vectors.json`, `Petrel/generator/tests/fixtures/commit_v2_vectors.json`, and `jacquard-repo/tests/fixtures/commit_v2_vectors.json`, exposed via `COMMIT_V2_TEST_VECTORS_JSON`, and consumed by tests across all three repositories without relative cross-workspace file dependencies.
6. **External producer & release status:** Producer deployment owner remains UNKNOWN and external producer deployment remains an operational rollout gate. Consumer cutover is explicitly Task 5 and external producer deployment is Task 11. Release of v2 enforcement in deployed consumers is BLOCKED until the accountable producer is deployed and consumer cutover is executed. Local reproducibility does not imply deployed reproducibility.

## Native leaf recovery and signed operation expiry (2026-09-05)

The two endpoint files below were regenerated on the existing `d3536e0f`
main tree without replacing its Space, Circle, runtime, or dependency surface.
The canonical PetrelCatbird chat schemas provide the optional
`pendingLeafRecoveryRequests` response field and `SignedOperationExpired` error.

Generation used Jacquard 0.13.0 at
`3287244a99262a361bd32873a871982da0a76c40`, matching this crate's dependency pin.
A scoped wrapper loads a copy of the 36 canonical
`PetrelCatbird/lexicons/blue/catbird/chat/*.json` schemas with
`LexiconCorpus::load_from_dir`, then calls
`CodeGenerator::with_mode(&corpus, "crate::generated".to_owned(), CodegenMode::Macro)`
and `write_to_disk` into a separate output directory. This uses the same
module root as the existing canonical Rust generator; the upstream CLI's
hardcoded `crate` root would produce different paths. Only the two listed
endpoint files were copied into this tree after `rustfmt --edition 2021`.
No generated file was hand-edited.

The generator's existing per-variant serde omission attributes are retained.
Focused tests cover typed expiry decoding, message preservation, and decoding
an absent message with the existing explicit-null serialization form; the
existing Space contract suite remains enabled.

| Input or generated output | SHA-256 |
| --- | --- |
| PetrelCatbird chat `blue.catbird.chat.getConversationState.json` | `75b2e89a35423d704fe4ca95ff0634be6d936013fa563be569c04bcbb8ea51eb` |
| PetrelCatbird chat `blue.catbird.chat.submitTransition.json` | `f843e0ee461008a116676038dabc49b1a1f351a1f06ae03672518a014acd9805` |
| Generated chat `get_conversation_state.rs` | `8748643995027c4a4ce3055eae4fb67f3b944f19252ab528e3955df6635eb301` |
| Generated chat `submit_transition.rs` | `937633a9d2102b980180b4ac3f1eb1cca7212335fc1863e1a1d57c9066de96ea` |

## Labyrinth namespace and `participantView.labyrinthHead` (2026-10-11)

This regen adds the generated `blue.catbird.labyrinth.*` namespace, the
optional `labyrinthHead` field on `blue.catbird.chat.defs#participantView`
(with its `#labyrinthHead` object), and protocol version `"2"` on
`blue.catbird.chat.declaration`. It replaces the hand-written
`LabyrinthHead` shim mls-ds used on `labyrinth-backend-20261004`. The base is
`integration/clean-chat-merge-20261004` (`5819783a`).

### Canonical command

Run from a workspace root holding `Petrel`, `PetrelCatbird`, `mls-ds` and
`catbird-atproto`, into a scratch output directory:

```sh
cargo run --manifest-path mls-ds/Cargo.toml -p mls-codegen -- \
  --lexdir Petrel/generator/lexicons \
  --lexdir PetrelCatbird/lexicons \
  --outdir "$RAW"
cp -R "$RAW" "$CANON"
find "$CANON" -name '*.rs' -print0 | xargs -0 rustfmt
```

### Scope

A full regen at these inputs also changes `lib.rs`, 62 `com_atproto` files
(different Petrel lexicon revision) and `blue_catbird/circle.rs` (this
PetrelCatbird line has no Circle Space declaration). None of that was
copied. Only these generator outputs were copied in, unmodified:

| File | Source |
| --- | --- |
| `blue_catbird/labyrinth.rs`, `blue_catbird/labyrinth/` (46 files) | `$CANON` (rustfmt, as the rest of the tree) |
| `blue_catbird/chat/declaration.rs` | `$CANON` |
| `blue_catbird/chat.rs` | `$RAW` |
| `blue_catbird.rs` | `$RAW` |

`chat.rs` and `blue_catbird.rs` are committed on the base without rustfmt
(the raw output reproduces the base files exactly apart from the Labyrinth
additions), so they were taken from `$RAW` to keep the diff to the new
definitions. No generated file was hand-edited.

### Pinned inputs

| Input | jj change / commit |
| --- | --- |
| `Petrel/generator/lexicons` | `qlruxysw` / `c3310596874757e8ee2940892d5bc37368b4e75b` (local) |
| `PetrelCatbird/lexicons` | `rwyusyut` / `4d6c2b1d329e434a8a05a57d57cb20002ea858e1` (local; sits on unpushed local main) |
| `mls-ds/codegen` | `slmrqksv` / `5210cfdcb030ca6edce11984ca2d00f62ef91b7e` (`labyrinth-backend-20261004`) |
| rustfmt | 1.9.0-stable (8bab26f4f6 2026-07-14) |

The Labyrinth lexicons are published on PetrelCatbird branch
`labyrinth-head-regen-20261011` (`55e4eff49f45c14f5240b3211ec2c81ae76b3c22`),
a lexicon-only port onto PetrelCatbird `main`. Its
`lexicons/blue/catbird/labyrinth` tree has the same hash as below, and the
same command over it produces byte-identical `blue_catbird/labyrinth.rs`,
`blue_catbird/labyrinth/` and `blue_catbird/chat/declaration.rs`, and the same
`labyrinthHead` additions in `chat.rs`. Its `chat.rs` differs elsewhere only
because PetrelCatbird `main` does not yet have the encrypted-request chat
lexicons this crate's base already carries.

Tree hashes are SHA-256 over sorted lines of `SHA256(file-bytes)  path`:

| Input or generated output | SHA-256 |
| --- | --- |
| `PetrelCatbird/lexicons` tree (`*.json`) | `0ab028c047bb9d8d3351b87204b56db98c74c2183b684d93432a9514ad7f72ad` |
| `PetrelCatbird/lexicons/blue/catbird/labyrinth` tree | `305f594868979202eeda53dcdc1e0dc2471b70a0cd9bb9db966cad8e8b166b5a` |
| `Petrel/generator/lexicons` tree (`*.json`) | `1f8da52e6a2ed2ba4696d85d26ae4234c55e68a95e1ac8eba7c2182e4653cc83` |
| `blue.catbird.chat.defs.json` blob | `d830abb92430704e52aaf0b47eda435a01be9fd1d5f61d52daf42c2b22a48bcd` |
| `blue.catbird.chat.declaration.json` blob | `99532fb6e3a2b52b7d34c568b15865b501d5b227947d655a6513734a0595ca92` |
| Generated `blue_catbird/chat.rs` | `d2291a52f9b5a3777882d03ada4d3f81983268bb8c9bbec1c3a24e258203f86e` |
| Generated `blue_catbird/chat/declaration.rs` | `d8a9205e955c4110f7065662af00b966325fc0c32b336a988b37222ee0a136fe` |
| Generated `blue_catbird.rs` | `a6bd3d81d167daea2ecbb03721fe7f0a429052fc7b2792ce992112c954ce9830` |
| Generated `blue_catbird/labyrinth.rs` | `827091893d3a1e417035a067609d4537796ab85ec4caec5691aefeb60dc13ae0` |
| Generated `blue_catbird/labyrinth/` tree | `3b8d9f12c8969dc2ae4be49da9cd21a5c35e9e25a6b65dc69465d3e947200c95` |

### Verification

- `catbird-atproto`: `cargo check` passes.
- `mls-ds` at `labyrinth-backend-20261004` (`5210cfdc`), no shim:
  `cargo check --workspace --all-targets --features catbird-server/test-support`
  passes, and
  `conversation_state_response_carries_participant_labyrinth_head` passes.
- `catbird-mls` at `labyrinth-backend-20261004` (`06349f0b`), with
  `labyrinth` at `main` (`f18a3471`):
  `cargo check --features labyrinth --all-targets` passes.

## `labyrinthRelay` raw-byte output (2026-10-14)

`labyrinthRelay` declares `output.encoding: "application/json"` with no
schema: the response is the relayed endpoint's body, byte for byte.
Jacquard generated a raw `LabyrinthRelayOutput { body }` but kept the
default JSON codec, so decoding a relayed body failed (Codex P1 on #10).
mls-codegen now gives every schemaless `application/json` output the raw
`encode_output`/`decode_output` Jacquard already emits for other raw
encodings (mls-ds `codegen/src/main.rs`, `patch_schemaless_json_outputs`).
In this corpus `labyrinthRelay` is the only such output.

Regenerated with the canonical command above, with mls-codegen at mls-ds
`ee9b1686e295` (branch `claude/project-thread-3h43ay`, mls-ds #57), Petrel
`c4f915c98fb3` (local) and PetrelCatbird `55e4eff49f45` (PetrelCatbird #5, now on
`main`). Only the new `XrpcResp` codec methods in
`blue_catbird/labyrinth/labyrinth_relay.rs` were taken. The rest of that
regen differs only by unrelated drift (a newer Petrel revision, and
`::core::marker::PhantomData` instead of `core::marker::PhantomData`).
With that one import line rewritten, the committed file equals the
regenerated file:

| Generated output | SHA-256 |
| --- | --- |
| `blue_catbird/labyrinth/labyrinth_relay.rs` as regenerated | `9060bc6d6085c44c9d78b23c8212338f1ee2619fda7bd7b9f8efa1c965a60681` |

`tests/labyrinth_relay_contract.rs` checks that a relayed JSON body survives
decode and encode unchanged.


## Historical October 1 Spaces provenance

# Generated Rust lexicon provenance

This record covers `src/generated/blue_catbird/chat.rs` at
`8d0026d4c1423b23d2def751fc88b36c3a1b949c`.

## Canonical command

Run from the `Catbird+Petrel` workspace root, after checkpointing the
`catbird-atproto` working copy with jj:

```sh
cargo run --manifest-path mls-ds/Cargo.toml -p mls-codegen -- \
  --lexdir Petrel/generator/lexicons \
  --lexdir PetrelCatbird/lexicons \
  --outdir catbird-atproto/src/generated
find catbird-atproto/src/generated -name '*.rs' -print0 | xargs -0 rustfmt
```

The command is the repository-authoritative Jacquard path documented in
`catbird-atproto/CLAUDE.md`; `mls-codegen` invokes Jacquard 0.12.1 and applies
the generated-file lint normalization.

## Pinned inputs and hashes

The clean-room reproduction used these exact jj commit IDs:

| Input | Revision |
| --- | --- |
| `Petrel/generator/lexicons` | `b59b3d457d2c4796df27c58740a2528f1dd2bfa0` |
| `PetrelCatbird/lexicons` | `8ec8acaa1137b68b57b78ebfaea9404d5923305b` |
| `mls-ds/codegen` | `00c16517d4e3032afa677310549f7660d07f7b78` |

The source revision is a local jj commit which is not exported as a Git
object. Its deterministic content-record hashes are SHA-256 over sorted lines
of `SHA256(file-bytes)  path`; the specific schema blob is hashed directly:

```text
PetrelCatbird/lexicons tree:                 e06f60133a21eb6d1b0c147e227e7c39e1bae362730895e83c87ea3a529192ba
PetrelCatbird blue.catbird.chat subset:      fa43ff27373981c23f23360c17c249526a1baeaedac68a6fa761e812ef41e054
blue.catbird.chat.defs.json blob (SHA-256):  88fb17ca9ca2bcc605c22123ba3ae801b2baf1f725afe85934680b5cd2f66c7a
```

The regenerated `src/generated/blue_catbird/chat.rs` is byte-identical to
the committed file:

```text
ae514c3c58f1cc2712cdc2d0821d083023757883f409266bfe9560295fcbda56
```

The full generated directory is intentionally not claimed byte-identical in
this check: the pinned source corpus has unrelated changes in other
namespaces. No generated file was hand-edited and no lexicon semantics were
changed for this provenance repair.

## Task 0A / Finding 6: `com.atproto.space` v2 SignedCommit surface

This record covers `src/generated/com_atproto/space.rs` and `src/generated/com_atproto/space/`
at `catbird-atproto` revision `urpktszl` (`8bf6222d`, review baseline `edd245fc`), with initial generation performed at `3c0262dc`.

### Canonical generation command

Scoped generation using `jacquard-codegen` from `jacquard-lexgen` (Jacquard 0.13.0 / `3287244a99262a361bd32873a871982da0a76c40`):

```sh
cargo run --manifest-path jacquard/Cargo.toml -p jacquard-lexgen --bin jacquard-codegen -- \
  --macro \
  -i Petrel/generator/lexicons/com/atproto/space \
  -o catbird-atproto/src/generated
find catbird-atproto/src/generated/com_atproto/space* -name '*.rs' -print0 | xargs -0 rustfmt
```

### Pinned inputs and deterministic hashes

#### 1. Initial Generation Point

| Input | Revision / Path | SHA-256 |
| --- | --- | --- |
| `Petrel/generator/lexicons/com/atproto/space/defs.json` | `quurkpuz` (`b409d73d`) | `a81cdee945eebe4117f2b74d51a4298f0d5c47675412ec6f95944d99cf67291d` |
| `Petrel/generator/lexicons/com/atproto/space` (tree) | `quurkpuz` (`b409d73d`) | `99dac4a569e6632a295a486b155a673e343f6774c9e99d12a977518209a5bafa` |
| `jacquard` (repo/api/lexgen) | `vkylwwum` (`8d85e730`) (parent `3287244a`) | `3287244a99262a361bd32873a871982da0a76c40` |
| `catbird-atproto` | `urpktszl` (`3c0262dc`) | — |
| Protocol `.pin` | `89deb9faca20e56fa2a262fe9746ed52bc1095ba` | — |

#### 2. Current Immutable Verification Contract & Fixtures (Round 5 / Final Fix Round)

| Repository / Artifact | Revision / Path | SHA-256 |
| --- | --- | --- |
| `catbird-atproto` | `urpktszl` (`8bf6222d`, baseline `edd245fc`) | — |
| `Petrel` | `quurkpuz` (`10180663`, baseline `2a427363`) | — |
| `jacquard` | `vkylwwum` (`970d672a`, baseline `0280b77c`) (parent `3287244a`) | `3287244a99262a361bd32873a871982da0a76c40` |
| `Petrel/generator/lexicons/com/atproto/space/defs.json` | `10180663` | `a81cdee945eebe4117f2b74d51a4298f0d5c47675412ec6f95944d99cf67291d` |
| Portable Vector Fixture (`commit_v2_vectors.json`) | `tests/fixtures/commit_v2_vectors.json` | `85c60d19154ed59f3d3b06aa80a3738c32e72baecd82de15bf48baabc6f5bede` |

### Output artifact digest

```text
catbird-atproto/src/generated/com_atproto/space.rs (SHA-256): bcbc7db4cd1a550883a97e641b5c334d923b62f3b231d47fa4e3af68645963a8
jacquard-api/src/com_atproto/space.rs (SHA-256):              bcbc7db4cd1a550883a97e641b5c334d923b62f3b231d47fa4e3af68645963a8
```

The generated `SignedCommit` types in `catbird-atproto` and `jacquard-api` are byte-identical.

### Contract & Verification Rules

1. **Wire rule:** `SignedCommit` requires only `ver`, `rev`, `hash`, and `sig` on the wire so legacy v1 payloads deserialize; all v2 transition fields (`did`, `space`, `prevRev`, `prevHash`, `path`, `action`, action-appropriate `cid`/`prevCid`, and `val` digest) are required by all v2 signers and verifiers.
2. **Verification policy / fail closed default:** Generic verifiers default to `CommitVerificationPolicy::StrictV2` which fails closed on v1 commits. Bounded migration requires caller-selected `DualReadWithCutoff { cutoff_rev }` or explicit `ExplicitMigrationPermitV1`. Acceptance of v1 cannot be perpetual or unconfigured.
3. **Omission tests:** Missing or illegal fields across create/update/delete actions cause deterministic verification failures dynamically tested against canonical omission vector descriptors.
4. **Generic CAR fail-closed:** `PermissionedCar::validate` fails closed on untrusted v2 commits; caller-supplied trusted context is verified via `validate_v2` or `validate_with_policy`.
5. **Portable cross-boundary vectors:** Canonical fixed literal vectors for transcripts, curves (Ed25519, NIST P-256, Secp256k1), CBOR, and omission vectors are published as self-contained fixtures in `catbird-atproto/tests/fixtures/commit_v2_vectors.json`, `Petrel/generator/tests/fixtures/commit_v2_vectors.json`, and `jacquard-repo/tests/fixtures/commit_v2_vectors.json`, exposed via `COMMIT_V2_TEST_VECTORS_JSON`, and consumed by tests across all three repositories without relative cross-workspace file dependencies.
6. **External producer & release status:** Producer deployment owner remains UNKNOWN and external producer deployment remains an operational rollout gate. Consumer cutover is explicitly Task 5 and external producer deployment is Task 11. Release of v2 enforcement in deployed consumers is BLOCKED until the accountable producer is deployed and consumer cutover is executed. Local reproducibility does not imply deployed reproducibility.

## Native leaf recovery and signed operation expiry (2026-09-05)

The two endpoint files below were regenerated on the existing `d3536e0f`
main tree without replacing its Space, Circle, runtime, or dependency surface.
The canonical PetrelCatbird chat schemas provide the optional
`pendingLeafRecoveryRequests` response field and `SignedOperationExpired` error.

Generation used Jacquard 0.13.0 at
`3287244a99262a361bd32873a871982da0a76c40`, matching this crate's dependency pin.
A scoped wrapper loads a copy of the 36 canonical
`PetrelCatbird/lexicons/blue/catbird/chat/*.json` schemas with
`LexiconCorpus::load_from_dir`, then calls
`CodeGenerator::with_mode(&corpus, "crate::generated".to_owned(), CodegenMode::Macro)`
and `write_to_disk` into a separate output directory. This uses the same
module root as the existing canonical Rust generator; the upstream CLI's
hardcoded `crate` root would produce different paths. Only the two listed
endpoint files were copied into this tree after `rustfmt --edition 2021`.
No generated file was hand-edited.

The generator's existing per-variant serde omission attributes are retained.
Focused tests cover typed expiry decoding, message preservation, and decoding
an absent message with the existing explicit-null serialization form; the
existing Space contract suite remains enabled.

| Input or generated output | SHA-256 |
| --- | --- |
| PetrelCatbird chat `blue.catbird.chat.getConversationState.json` | `75b2e89a35423d704fe4ca95ff0634be6d936013fa563be569c04bcbb8ea51eb` |
| PetrelCatbird chat `blue.catbird.chat.submitTransition.json` | `f843e0ee461008a116676038dabc49b1a1f351a1f06ae03672518a014acd9805` |
| Generated chat `get_conversation_state.rs` | `8748643995027c4a4ce3055eae4fb67f3b944f19252ab528e3955df6635eb301` |
| Generated chat `submit_transition.rs` | `937633a9d2102b980180b4ac3f1eb1cca7212335fc1863e1a1d57c9066de96ea` |

## Upstream `com.atproto.space` v1 SignedCommit restoration (2026-10-01)

This section supersedes "Task 0A / Finding 6" above. The v2 authenticated
transition `SignedCommit` shape was a Catbird invention that upstream never
adopted (decision D in `Catbird+Petrel/docs/DECISIONS.md`). Petrel
re-vendored `com.atproto.space` and `com.atproto.simplespace` verbatim from
bluesky-social/atproto PR #5187 at
`57b0a0424fb27d8e4989e74fa37fbc0ce4527ded` (Petrel bookmark
`spaces-upstream-defs-20261001`). `SignedCommit` now carries only `ver`,
`hash`, `ikm`, `sig`, `mac`, and `rev`, all required. The v2 vector fixture
`tests/fixtures/commit_v2_vectors.json` and its tests were retired.

### Generation

`mls-codegen` from mls-ds `d23bea50` (Jacquard 0.13.0 at
`3287244a99262a361bd32873a871982da0a76c40`, matching this crate's pin) was run
twice into scratch directories, each followed by `rustfmt --edition 2021`:

1. baseline: Petrel `747c83bf` lexicons + PetrelCatbird `045e4e9c` lexicons;
2. new: the re-vendored Petrel lexicons + the same PetrelCatbird lexicons.

A full-tree replacement would have rewritten 459 unrelated files
(`::core` vs `core` paths, module-root and feature-gate differences from the
mixed generation history above). Only the files whose output differs between
the two runs were copied in verbatim:

- `src/generated/com_atproto/space.rs`
- `src/generated/com_atproto/space/notify_credential_revoked.rs` (new)
- `src/generated/com_atproto/simplespace.rs`
- `src/generated/com_atproto/simplespace/{check_user_access,create_space,get_space,list_members,update_space,put_member}.rs`
- `src/generated/com_atproto/simplespace/add_member.rs` removed (upstream renamed it `putMember`)

No generated file was hand-edited.

| Input or output | SHA-256 |
| --- | --- |
| Petrel `com/atproto/space/defs.json` | `e46a24653498f62bdcd7a0529edd572e526669595b4b5bb513c94b9113d46601` |
| Generated `src/generated/com_atproto/space.rs` | `5427607e7db9b8ab258edcf5d47ad7126d4eb9802530d48ad97419fea5401670` |

## atproto Spaces October 1, 2026 alpha (2026-10-02)

This section extends the 2026-10-01 restoration above to the October 1 alpha
release of atproto Spaces (atproto `679724ad62eb9a02f7f40429c3c4fdd65d3e4c79`,
published as npm `0.0.0-spaces-alpha-20261001173819`). Petrel re-vendored
`com.atproto.space` and `com.atproto.simplespace` from that commit in
`f2b76d1a769f3ca66871755b51f0988734fbfc8b`, an ancestor of the Petrel lane
bookmark `spaces-oct1-20261002` (that bookmark was at `16dffa8d` when this was
written; the commits after `f2b76d1a` up to `16dffa8d` do not touch the
`space` or `simplespace` lexicons). Against the previous vendor (Petrel
`368b5f33bb68fc18b4b980733dba3c4a8f0be621`, atproto `57b0a042`) exactly five
lexicons changed:

- `space.notifyWrite`: `rev` renamed `repoRev`; optional `spaceRev` and
  `prevSpaceRev` (set only on notifications forwarded to syncers); new
  declared errors `SpaceNotFound` and `FutureRev`.
- `space.listRepos`: entries are `{did, repoRev, hash, spaceRev}`; the cursor
  is an exclusive space-revision checkpoint (plain string, no `tid` format)
  and is omitted on an empty page.
- `space.listSpaces`: query filter `type` renamed `spaceType`.
- `simplespace.createSpace`: required body field `type` renamed `spaceType`.
- `space.getSpaceCredential`: descriptions only (HTTP Message Signature
  binding instead of DPoP `cnf.jkt`).

`space.notifyCredentialRevoked` (`{space, credentials[1..100]}`) was already
present from the 2026-10-01 vendor; its lexicon is byte-identical at
`679724ad`, and the committed `notify_credential_revoked.rs` is byte-identical
to this run's output.

### Generation

Same method as 2026-10-01. `mls-codegen` from mls-ds `d23bea50810b`
(Jacquard 0.13.0 at `3287244a99262a361bd32873a871982da0a76c40`) was exported
with `jj file show` and built in a scratch directory, then run twice, each
followed by `rustfmt --edition 2021`:

1. baseline: Petrel `368b5f33` lexicons + PetrelCatbird `045e4e9c` lexicons;
2. new: Petrel `f2b76d1a` lexicons + the same PetrelCatbird lexicons.

The two output trees differ in exactly five files, which were copied in
verbatim; no module index changed and no generated file was hand-edited:

- `src/generated/com_atproto/space/notify_write.rs`
- `src/generated/com_atproto/space/list_repos.rs`
- `src/generated/com_atproto/space/list_spaces.rs`
- `src/generated/com_atproto/space/get_space_credential.rs`
- `src/generated/com_atproto/simplespace/create_space.rs`

Positive control: the baseline run reproduces the committed 2026-10-01
`create_space.rs`, `space.rs`, `simplespace.rs`, and every other file copied
on 2026-10-01 byte-for-byte. Older space files that predate that copy (for
example `notify_write.rs`) differed from the baseline only in `core::` vs
`::core::` and `crate::com_atproto` vs `crate::generated::com_atproto` paths,
the mixed-history drift noted above; the copied files now carry the
`mls-codegen` form, like the other files copied on 2026-10-01. The
`namespace-atproto-space` gates in `com_atproto.rs` and `lib.rs` are
untouched.

| Input or output | SHA-256 |
| --- | --- |
| mls-ds `d23bea50` `codegen/src/main.rs` | `f2d5432492f4675319a1209730ef43c4375e98e41c385c3ee929e0e50305f452` |
| Petrel `f2b76d1a` `space/*.json` + `simplespace/*.json` (aggregate; command below) | `8c5ea869f1658df5a31e8ec527b0c5f82ea5899f514f1b1087711ec16a8e22ec` |
| Petrel `com/atproto/space/notifyWrite.json` | `535cbfcdda1f6a2f399d4bb7d3c984ede0324f55651718e6604a93ce8dc9aec7` |
| Petrel `com/atproto/space/listRepos.json` | `43b60646969ca2df00014696a9ca86633716da97cc2cb0929348858ac38f2cb9` |
| Petrel `com/atproto/space/listSpaces.json` | `b10db2321de10cdc783804f7d8882ec99e4e76f417283e462f74624dd314d5b8` |
| Petrel `com/atproto/space/getSpaceCredential.json` | `95fb72626acb3c4011c4a3f19d1e9d57ce0410ac4e5243747810c35b84952de5` |
| Petrel `com/atproto/space/notifyCredentialRevoked.json` | `db181622dfceb534b08a0713a39725f13874d27d49d748e815f1f8a3b815d13e` |
| Petrel `com/atproto/simplespace/createSpace.json` | `36d260eae7230f543c5d88c2d33f101dd6150e297a9027507bce362a1cbec037` |
| Generated `space/notify_write.rs` | `bfd847aa69b1f3293c58e837ad7f097bbb0cbcb7e05f2843ffa69440ad1e50e6` |
| Generated `space/list_repos.rs` | `3b6e2c06c6b176d1a80634c1fd48d71699365bd6f5e7531f1acf04049e7c5571` |
| Generated `space/list_spaces.rs` | `1f3d1baafd5b3bf4a9f676eb8555151961bf3d01e8b8c2d2a79c6a9e3a31c508` |
| Generated `space/get_space_credential.rs` | `810386f9053cceed50097dd3a00cddf1e13d736713f2490421eee18da123c024` |
| Generated `simplespace/create_space.rs` | `eb58ca2993c20e1d79065fb7dbfed229292ae337bc276c9c68d03a62ff36e5fb` |

The per-file Petrel paths above are relative to `generator/lexicons/`. The
aggregate lexicon hash hashes paths relative to
`generator/lexicons/com/atproto`, and reproduces only from that directory:

```bash
cd Petrel/generator/lexicons/com/atproto   # at f2b76d1a
shasum -a 256 space/*.json simplespace/*.json | LC_ALL=C sort -k2 | shasum -a 256
```

### Consumer impact

These are breaking renames for struct-literal and field-access consumers
(`circle-appview`): `NotifyWrite.rev` becomes `repo_rev` and gains
`space_rev` / `prev_space_rev`; `list_repos::Repo.rev` becomes `repo_rev` and
gains a required `space_rev`; `ListSpaces.r#type` and `CreateSpace.r#type`
become `space_type` (builder methods `space_type` / `maybe_space_type`); the
`notifyWrite` response error type is now `NotifyWriteError` instead of
`GenericError`.

`tests/com_atproto_space_surface.rs` covers the new wire shapes: both
notifyWrite hops, the declared errors, listRepos entries and empty-page cursor
omission, an opaque cursor string, and the `spaceType` renames. Pre-Oct-1
bodies are rejected with the specific missing field.
