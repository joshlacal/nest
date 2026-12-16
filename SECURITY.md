# Security Policy (`nest`)

## Security Architecture Highlights

- **Memory & concurrency safety:** `catbird/` enforces `#![cfg_attr(not(test), forbid(unsafe_code))]`, and `circle-appview/` verifies `SpaceLockManager`, `MemberRefreshCoordinator`, and JTI replay fences under `Shuttle` randomized concurrency testing (`--features shuttle`).
- **Confidential OAuth & hybrid PQ TLS:** `catbird/` stores upstream OAuth tokens encrypted with AES-256-GCM in Redis/Valkey, signs PDS requests with DPoP, enforces strict SSRF and canonical-NSID guards, and leads outbound TLS 1.3 handshakes with `X25519MLKEM768`.
- **Blind MLS push wakes (`SealedWake` v2):** `blue.catbird.push.registerKey` binds keys to verified `blue.catbird.chat.declaration/self` home delivery services (`#75`) and session fingerprints, sealing padded wake envelopes for APNs and service-account FCM HTTP v1 (`#72`).

## Reporting a Vulnerability

**Do not open a public GitHub issue or pull request for security vulnerabilities.**

1. **GitHub Private Vulnerability Reporting (Preferred):** Report privately at `https://github.com/joshlacal/nest/security/advisories/new`.
2. **Email Fallback:** Email **`security@catbird.blue`** with the repository name, commit SHA, affected service (`catbird` or `circle-appview`), affected invariant (`I1`–`I16`, `CB-44`–`CB-48`), and minimal reproduction steps.

## Coordinated Disclosure Policy

- **Acknowledgement:** Within 48 hours.
- **Triage:** Within 5 business days.
- **Coordinated Embargo:** Up to 90 days for cryptographic (`MLS 0x0010 ML-KEM-768 + X25519 hybrid`, `Partridge LBYS v2 Hawk HPKE / DNDK-GCM / CPace+ML-KEM-768`, `I13` receipts, `atproto-spaces` RFC 9421 / HPKE Export MACs), client-storage (`SQLCipher` / `sqlite3mc` OPFS), or federation vulnerabilities so client app-store updates and self-hosted server operators can upgrade safely before proof-of-concept details are published.

## Licensing

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`), at your option.
