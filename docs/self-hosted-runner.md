# Self-Hosted CI Runner

Heavy Rust compilation and contract test jobs in this repository run on a self-hosted GitHub Actions runner instead of GitHub-hosted cloud runners.

## Expected Runner Label

- **Label:** `self-hosted` (the default label applied automatically when registering a GitHub Actions runner).
- **Workflows using `self-hosted`:**
  - `.github/workflows/mls-contracts.yml` (`contracts`)
- **Workflows remaining on GitHub-hosted runners:**
  - `workflow-lint.yml`, `security-audit.yml`, `rustdoc-pages.yml`, and `release.yml`.

## Required Local Tools

Install these tools on the machine hosting the runner:

- **Rust toolchain (`rustup`)**: Workflows run `rustup install` using `rust-toolchain.toml` and add the `wasm32-unknown-unknown` target.
- **`git` (>= 2.31)**: Used for sibling repository checkouts and `GIT_CONFIG_*` mirror redirects (without modifying `~/.gitconfig`).
- **`cargo-machete`**: Installed automatically via `taiki-e/install-action` if not already on `PATH`.
- **C/C++ build toolchain & `cmake`**: Required by native dependencies compiled during `catbird-mls` contract checks.

## Local Machine Protections

- `Swatinem/rust-cache` is gated behind `if: runner.environment == 'github-hosted'`, so the runner uses your local Cargo cache (`~/.cargo`) directly without uploading/downloading multi-GB archives or pruning local caches.
- No `git config --global` or `rustup default` changes are performed by the workflow.

## Registering the Runner

1. Open **Settings → Actions → Runners → New self-hosted runner** in `joshlacal/catbird-atproto` (or register an organization/group runner shared across repositories).
2. Download and unpack the GitHub Actions runner package for your OS/architecture.
3. Configure the runner (the `self-hosted` label is added automatically):
   ```bash
   ./config.sh --url https://github.com/joshlacal/catbird-atproto --token <REGISTRATION_TOKEN>
   ```
4. Start the runner interactively or install it as a background service:
   ```bash
   ./run.sh
   # Or as a service:
   ./svc.sh install && ./svc.sh start
   ```
