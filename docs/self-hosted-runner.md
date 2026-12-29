# Optional Self-Hosted CI Runner

**Ordinary contributors do not need to register a self-hosted runner.** All `pull_request` and `push` runs of `.github/workflows/mls-contracts.yml` (`contracts`) execute on GitHub-hosted `ubuntu-24.04` runners.

Maintainers with write access may optionally run `.github/workflows/mls-contracts.yml` on a dedicated self-hosted runner by manually dispatching the workflow from the default branch of `joshlacal/catbird-atproto`.

## Runner Selection & Default Fallback

- **Pull requests and pushes:** Always run on GitHub-hosted `ubuntu-24.04`.
- **Manual `workflow_dispatch` runs:** Default to `ubuntu-24.04` (`use_self_hosted: false`).
- **Optional self-hosted execution:** Only activated when **all** of the following are true:
  1. The workflow is triggered manually via `workflow_dispatch` (trusted maintainer run).
  2. The selected ref is the default branch of `joshlacal/catbird-atproto`. Other branches, tags and forks use the hosted runner.
  3. The `use_self_hosted` workflow input is explicitly set to `true`.
  4. The repository Actions variable `MLS_CONTRACTS_SELF_HOSTED_ENABLED` is set to `true`.
- **Fallback when absent:** If `MLS_CONTRACTS_SELF_HOSTED_ENABLED` is unset or not `'true'` (or `use_self_hosted` is `false`), the job automatically falls back to `ubuntu-24.04`.
- **Dedicated runner labels:** `["self-hosted", "catbird-atproto-contracts"]` (never an unqualified `self-hosted` runner).
- **Workflows always on GitHub-hosted runners:**
  - `workflow-lint.yml`, `security-audit.yml`, `rustdoc-pages.yml`, `release.yml`, and `sibling-repin.yml`.

## Required Local Tools (Maintainer Self-Hosted Runners)

Install these tools on the machine hosting the dedicated runner:

- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml` and add the `wasm32-unknown-unknown` target to that toolchain.
- **`git` (>= 2.31)**: Used for sibling repository checkouts and `GIT_CONFIG_*` mirror redirects (without modifying `~/.gitconfig`).
- **`python3`**: Used by `.github/scripts/check-sibling-pins.py` and `.github/scripts/test-sibling-helpers.py`.
- **`cargo-machete`**: Installed automatically via `taiki-e/install-action` if not already on `PATH`.
- **C/C++ build toolchain & `cmake`**: Required by native dependencies compiled during `catbird-mls` contract checks.

## Local Machine Protections

- `Swatinem/rust-cache` is gated behind `if: runner.environment == 'github-hosted'`, so self-hosted runs use the local Cargo cache (`~/.cargo`) directly without uploading/downloading multi-GB archives or pruning local caches.
- No `git config --global` or `rustup default` changes are performed by the workflow; the `jacquard` mirror redirect is scoped via `GIT_CONFIG_*` job environment variables.
- Pinned sibling repositories are checked out into a fresh isolated directory under `${RUNNER_TEMP}`.

## Registering a Dedicated Runner (Optional, Maintainers Only)

1. Open **Settings → Actions → Runners → New self-hosted runner** in `joshlacal/catbird-atproto` (or register an organization/group runner shared across repositories).
2. Download and unpack the GitHub Actions runner package for your OS/architecture.
3. Configure the runner with the dedicated `catbird-atproto-contracts` label (`self-hosted` is added automatically):
   ```bash
   ./config.sh \
     --url https://github.com/joshlacal/catbird-atproto \
     --token <REGISTRATION_TOKEN> \
     --labels catbird-atproto-contracts
   ```
4. Start the runner interactively or install it as a background service:
   ```bash
   ./run.sh
   # Or as a service:
   ./svc.sh install && ./svc.sh start
   ```
5. In **Settings → Secrets and variables → Actions → Variables**, create the repository variable `MLS_CONTRACTS_SELF_HOSTED_ENABLED` with value `true`.
6. Trigger **Actions → Validate MLS and Space contracts → Run workflow** on the default branch with **Run on dedicated self-hosted runner** checked.
