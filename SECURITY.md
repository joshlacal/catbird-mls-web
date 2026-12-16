# Security Policy (`catbird-mls-web`)

## Reporting a Vulnerability

**Do not open a public GitHub issue or pull request for security vulnerabilities.**

1. **GitHub Private Vulnerability Reporting (Preferred):** Report privately at `https://github.com/joshlacal/catbird-mls-web/security/advisories/new`.
2. **Email Fallback:** Email **`security@catbird.blue`** with the repository name, commit SHA, affected invariant (`I1`–`I16`, `CB-1`–`CB-48`), and minimal reproduction steps.

## Coordinated Disclosure Policy

- **Acknowledgement:** Within 48 hours.
- **Triage:** Within 5 business days.
- **Coordinated Embargo:** Up to 90 days for cryptographic (`MLS 0x0010 ML-KEM-768 + X25519 hybrid`, Partridge / Labyrinth `blue.catbird.partridge.*` `Hawk HPKE / AES-256-DNDK-GCM / CPace+ML-KEM-768`, `I13` receipts, `atproto-spaces` RFC 9421 / HPKE Export MACs / `catbird-space-read-cap+jwt`), client-storage (`sqlite3mc` ChaCha20 OPFS VFS / single-threaded worker FFI), or federation vulnerabilities so web deployments and self-hosted server operators can upgrade safely before proof-of-concept details are published.

## Licensing

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`), at your option.
