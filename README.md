# Nest

This repository houses two standalone Rust/Axum backend services for Catbird on the AT Protocol: the **`catbird/`** confidential OAuth BFF gateway (with unified social, DM, and MLS push delivery) and the **`circle-appview/`** encrypted Circles AppView. Both services consume pinned `Petrel` and `PetrelCatbird` Rust crates from sibling checkouts (`scripts/canonical-sibling-provenance.conf`).

| Service | Responsibilities | Documentation |
| --- | --- | --- |
| `catbird/` | Confidential OAuth 2.1 (CAB / DPoP) session gateway, generic PDS XRPC proxy (including `x-atproto-bsky-topics` forwarding up to 2 KiB, `blue.catbird.chat.*` MLS routing, `blue.catbird.intel.*` / `blue.catbird.onboarding.*` proxying, and first-party `#atproto_labeler` report intake), and unified APNs + FCM HTTP v1 push gateway (`filterAutomatedAccounts`, `filterSuspectedSpam`, engagement rollups, and `SealedWake` v2 MLS wakes). | [Gateway setup](catbird/README.md) · [Request routing](NEST_ARCHITECTURE.md) |
| `circle-appview/` | Standalone AppView (`did:web:circles.catbird.blue#atproto_circles`) indexing audience metadata, feeds, threads, notifications, and moderation state for encrypted private Circles backed by AT Protocol Spaces (`at:space/` URIs, `MemberRefreshCoordinator`, `SpaceLockManager`, and `Shuttle`-verified concurrency primitives). | [Circle AppView guide](circle-appview/README.md) · [Spaces protocol](circle-appview/PROTOCOL_20261112.md) · [Identity lifecycle](circle-appview/IDENTITY_LIFECYCLE.md) |

## Verification & Operations

- Maintainer & coding-agent reference (both services, CI `CATBIRD_INTEL_READ_TOKEN` gating, OAuth scopes, push workers): [AGENTS.md](AGENTS.md)
- CI pipeline (`catbird` & `circle-appview` matrix): [`.github/workflows/nest-ci.yml`](.github/workflows/nest-ci.yml)
- Encrypted off-server PostgreSQL backups: [ops/backups/README.md](ops/backups/README.md)
- Security policy & coordinated disclosure: [SECURITY.md](SECURITY.md)
