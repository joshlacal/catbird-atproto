# Security Policy (`catbird-atproto`)

## Reporting a Vulnerability

**Do not open a public GitHub issue or pull request for security vulnerabilities.**

1. **GitHub Private Vulnerability Reporting (Preferred):** Report privately at `https://github.com/joshlacal/catbird-atproto/security/advisories/new`.
2. **Email Fallback:** Email **`security@catbird.blue`** with the repository name, affected crate (`catbird-atproto`, `atproto-spaces`, or `atproto-spacesd`), commit SHA, affected invariant (`I1`–`I16` or `CB-44`–`CB-48`), and minimal reproduction steps.

## Safety Baseline

All three workspace crates (`catbird-atproto`, `atproto-spaces`, and `atproto-spacesd`) enforce `#![forbid(unsafe_code)]`.

## Coordinated Disclosure Policy

- **Acknowledgement:** Within 48 hours.
- **Triage:** Within 5 business days.
- **Coordinated Embargo:** Up to 90 days for cryptographic (`MLS 0x0010 ML-KEM-768+X25519`, `Partridge` [formerly `Labyrinth`] Hawk HPKE / DNDK-GCM / CPace+ML-KEM-768, `I13` receipts, `atproto-spaces` / `atproto-spacesd` CB-45 `catbird-space-read-cap+jwt` capability grants, RFC 9421 HTTP signatures, and HPKE Export MACs), client-storage (`SQLCipher` / `sqlite3mc` OPFS), or federation vulnerabilities so client app-store updates and self-hosted server operators can upgrade safely before proof-of-concept details are published.

## Licensing

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`), at your option.
