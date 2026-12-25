# Catbird Circle AppView (`circle-appview/`)

Standalone Rust/Axum AppView (`did:web:circles.catbird.blue#atproto_circles`) for encrypted private **Catbird Circles** backed by AT Protocol Spaces (`at:space/` URIs).

`circle-appview` operates with its own confidential OAuth client identity and PostgreSQL 16 database (`circle_appview`), completely decoupled from `catbird/` (`nest` forwards client XRPC requests solely via standard AT Protocol `atproto-proxy` headers through the user's PDS).

## Protocol & Security Architecture

- **AT Protocol Spaces profile (`PROTOCOL_20261112.md`):** Targets exact `CIRCLE_PROTOCOL_REVISION = "1f510f8e36a973f6fd055da349b586918805ae66"` (November 12 Spaces Lexicons with canonical `at:space/{authorityDid}/{spaceType}/{skey}` URIs; `SUPPORTS_IMAGES = false` until private blob serving is qualified across supported hosts).
- **Cryptographic Space sync:** Exchanges single-use member delegation tokens at the Circle authority's `com.atproto.space.authorizeSpaceSync` endpoint for `cnf.kid`-bound `atproto-space-credential+jwt` tokens, signs reads with RFC 9421 `atproto-space-credential` proofs, verifies RFC 9180 DHKEM(P-256, HKDF-SHA256) `Export` response MACs, and validates `application/vnd.dasl.star` (STAR v0.2) snapshots and LtHash digests before projecting records (`src/space_client.rs`, `src/space_mac.rs`, `src/space_signature.rs`, `src/space_star.rs`).
- **Low-latency coalesced refreshes (`#69`, `MemberRefreshCoordinator`):** `src/member_refresh.rs` coalesces concurrent and same-tick member-list / access refreshes per Space and reuses pooled HTTP clients across Space hosts, eliminating redundant authority round-trips on Circle feed and thread loads.
- **`SpaceLockManager` & `Shuttle` concurrency proofs (`1c7e2bbaf3af`, `5fc50621cca0`):** `src/access.rs` and `src/sync_primitives.rs` serialize per-Space state transitions with deterministic `SpaceLockGuard` drop ordering and JTI nonce replay fences. The optional `shuttle` Cargo feature (`shuttle = ["dep:shuttle"]`) runs randomized concurrency torture tests over access locking, same-tick refresh coalescing, and JTI nonces in `tests/shuttle_access_and_nonce.rs`.
- **Confirmed identity & deletion lifecycle (`IDENTITY_LIFECYCLE.md`):** `src/identity_events.rs` consumes `#identity` and `#account` hints from `CIRCLE_IDENTITY_RELAY_URL` (`wss://`, DNS-pinned TLS), gating serving on `circle_account_status` and executing irreversible author/authority purges only after confirming terminal deletion against the account's current PDS (`active: false, status: "deleted"` or `RepoNotFound` paired with a relay deletion event) or a `plc_tombstone` at the PLC directory.
- **Petrel Rust SDK:** Built on `petrel-core`, `petrel-api`, `petrel-spaces`, `petrel-lexicon`, and `petrel-catbird` sibling crates pinned in [`../scripts/canonical-sibling-provenance.conf`](../scripts/canonical-sibling-provenance.conf).

## Background Tasks & Retention

`run_server_with_shutdown` (`src/lib.rs`) coordinates graceful drain across all background workers:

| Task | Interval / Window | Purpose |
|---|---|---|
| `identity_events::spawn` | Continuous `wss://` consumer + 60 s unconfirmed re-check | Confirms `#identity` / `#account` status against current PDSes under a PostgreSQL advisory lock. |
| `sync::spawn_revision_sweep_task` | `REGISTRATION_REAUTH_INTERVAL_SECS` (5 min) | Reauthorizes active Spaces, refreshes `circle_space_notify_tokens`, and catches up missed writer revisions. It then reads a few writing members' repos directly, because a member's server need not tell the Space host about a reply or like. |
| `spawn_jti_cleanup_task` | Every 60 s | Deletes expired service-auth / credential JTI replay nonces (`auth_jti_nonce`). |
| `spawn_rejections_cleanup_task` | Hourly, 7-day retention | Prunes expired Circle validation rejection records. |
| `story_halves::spawn_sweep_task` | At startup, then every 60 s | Destroys the service's halves of Circle stories: of ended stories within about a minute, even if the database fails while the service runs, and of deleted Circles and stories within a few minutes of this service learning of the deletion. The service gives out no half after its story ends, whether or not the file is gone yet. |
| `story_halves::spawn_check_task` | At startup, then every 2 min | Asks each story owner's own server whether the story's record still exists (`com.atproto.space.getRecord`), and gives up the half of a deleted one. The check has credentials of its own, obtained with the owner's sign-in or, without one, any member's. It asks 32 owners at a time, for at most 30 s each and 2 min in all. Owners it didn't reach come first the next time. A shutdown waits up to 20 s for a credential that is being obtained. A story that was deleted before this service saw it can take about 20 minutes from when its half was stored, since its owner may only be late to publish it. A half stays until its story ends while no credential can be obtained, or the owner's server can't be reached or gives any answer but that the record or repository isn't there. That answer counts only if the owner's DID document, fetched anew, still names that server. |
| `spawn_tombstone_purge_task` | Hourly, **30-day** `TOMBSTONE_RETENTION_DAYS` | Retains deleted Circle tombstones for 30 days (so returning offline devices receive `AccessRemoved` and purge local caches) before permanent removal (`NotFound`). |

## Configuration

Copy `.env.example` to `.env` for local runs. Key settings (`src/config.rs`):

- `DATABASE_URL`: PostgreSQL 16 connection URL (16 migrations under `migrations/`, `20260824000001_initial.sql` through `20261224000001_story_halves.sql`).
- `SESSION_ENCRYPTION_KEY`: 32-byte hex key (`openssl rand -hex 32`) sealing stored OAuth session material.
- `APPVIEW_BASE_URL`: Public HTTPS origin (loopback HTTP allowed only in local development) receiving `com.atproto.space.confirmRegistration` and `com.atproto.space.notifySpaceUpdate` callbacks.
- `CIRCLE_IDENTITY_RELAY_URL`: Trusted `wss://` relay origin for `#identity` and `#account` lifecycle events (required for `/xrpc/*` serving readiness and `getCapabilities.enabled`).
- `CIRCLE_STORY_HALVES_DIR` (optional): Private directory for the service's halves of story keys, one file each (`src/story_halves.rs`). **Never back it up**: a story ends for good because these files exist nowhere else. The service makes the directory (mode 0700) if it's missing, and won't start if another account can use it. See `.env.example` for where to put it. Unset, the service stores no halves and stories are off.
- `HOST` / `PORT`: Bind address for the Axum listener.

## Circle stories

A story is one `blue.catbird.circle.story` record in the repository of an encrypted Circle's owner: a picture that ends at most 24 hours after it was posted. Its key is split, and this service holds one half. Its address on these routes is `at://<owner>/blue.catbird.circle.story/<rkey>`.

| Route | Who | What it does |
|---|---|---|
| `putStoryHalf` | Owner | Stores the half before the record is written. Sending the same request again is safe. |
| `getStoryHalf` | Current members | Returns the half of a running story, with `Cache-Control: no-store, private`. |
| `endStory` | Owner | Destroys the half. |
| `listStories` | Current members | Running stories, oldest first within a Circle, in pages of at most 50 entries and about 8 MiB. |

`CIRCLE_STORY_HALVES_DIR` is the single switch: unset, these routes answer `UnsupportedPDS` and `getCapabilities.supportsStories` is false. A sync that sees a story's record deleted destroys its half. While `supportsImages` is false, `getMedia` serves only the picture of a listed story.

## Build & Test

1. Ensure `Petrel` and `PetrelCatbird` are checked out beside `nest` at the revisions in [`../scripts/canonical-sibling-provenance.conf`](../scripts/canonical-sibling-provenance.conf) and verify provenance:

   ```sh
   ../scripts/check-canonical-sibling-provenance.sh circle-appview
   ```

2. Run formatting, lints, PostgreSQL-backed integration tests, and `Shuttle` concurrency proofs from `circle-appview/`:

   ```sh
   export DATABASE_URL="postgres://postgres@127.0.0.1:5440/postgres"
   export SESSION_ENCRYPTION_KEY="$(openssl rand -hex 32)"

   cargo fmt -- --check
   cargo clippy --locked
   cargo test --locked --no-fail-fast
   cargo test --locked --features shuttle --test shuttle_access_and_nonce
   ```

   (`tests/aggregate_public_budget.rs` spawns its byte-budget assertion in an isolated subprocess automatically during `cargo test`.)

## Deep-Dive Specs

- Spaces wire transport, STAR v0.2 verification, and `notifySpaceUpdate` callbacks: [PROTOCOL_20261112.md](PROTOCOL_20261112.md)
- Relay `#identity` / `#account` confirmation, `circle_account_status` gating, and history-gap recovery: [IDENTITY_LIFECYCLE.md](IDENTITY_LIFECYCLE.md)
