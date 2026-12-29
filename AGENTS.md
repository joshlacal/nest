# `nest` Contributor & Agent Guide (`catbird/` & `circle-appview/`)

## Overview

`nest` contains two independent Rust/Axum services sharing pinned `Petrel` and `PetrelCatbird` sibling crates (`scripts/canonical-sibling-provenance.conf`):

1. **`catbird/` (Confidential OAuth BFF Gateway & Unified Push Service):** Acts as a confidential AT Protocol OAuth 2.1 client (Client Assertion Backend / CAB + DPoP) for Catbird iOS, macOS, Android, and `catmos-web`. Clients hold an opaque Nest session identifier (`Authorization: Bearer` or `catbird_session` cookie); `catbird` holds encrypted upstream tokens in Redis/Valkey, signs PDS requests with DPoP over hybrid post-quantum TLS (`X25519MLKEM768` via `rustls-pq`), routes `blue.catbird.chat.*` and `blue.catbird.intel.*` XRPC calls, ingests first-party `#atproto_labeler` moderation reports, and delivers all APNs and FCM HTTP v1 push notifications. Enforces `#![cfg_attr(not(test), forbid(unsafe_code))]` (`catbird/src/lib.rs`).
2. **`circle-appview/` (Encrypted Circles AppView):** Standalone AppView (`did:web:circles.catbird.blue#atproto_circles`) with its own OAuth client identity that indexes encrypted private Circles backed by AT Protocol Spaces (`at:space/` URIs, protocol revision `1f510f8e36a973f6fd055da349b586918805ae66`). Uses `MemberRefreshCoordinator` for coalesced member refreshes and reused HTTP clients (`#69`), plus `SpaceLockManager` (`sync_primitives.rs`) verified under `Shuttle` randomized concurrency proofs (`--features shuttle`). See [`circle-appview/README.md`](circle-appview/README.md).

### VCS & Confidentiality Rules

- **Jujutsu (`jj`) only:** `jj` is the sole VCS writer; never run mutating `git` commands. Always finish commits with `jj new`.
- **Confidentiality gate (`D10_CONFIDENTIALITY`):** Never write internal review-ID tokens in docs, comments, or tests; use public identifiers (`CB-44`–`CB-48`, `I1`–`I16`, `D-1`–`D-10`, `O1`–`O13`).

## Build, Lint & Test

Run the single Jujutsu-compatible pre-push check script before `jj git push` (runs `gitleaks` on local changes, sibling provenance, `cargo fmt`, `cargo clippy --locked`, and `cargo audit` honoring each service's `.cargo/audit.toml`):

```bash
./scripts/check.sh            # checks both catbird and circle-appview
./scripts/check.sh catbird    # or target a single service
```

Individual commands:

```bash
# Static checks enforced by CI (no database, Redis, or sibling checkouts required)
find catbird circle-appview -path '*/target' -prune -o -type f -name '*.rs' -print0 | sort -z | xargs -0 rustfmt --edition 2021 --check
find scripts ops -type f -name '*.sh' -print0 | sort -z | xargs -0 shellcheck

# Verify pinned Petrel and PetrelCatbird sibling commits before building or releasing
./scripts/check-canonical-sibling-provenance.sh

# 1. catbird/ BFF gateway
(cd catbird && cargo fmt -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo audit && cargo test --locked)
(cd catbird && cargo run --locked --bin catbird)

# 2. circle-appview/ encrypted Circles AppView
(cd circle-appview && cargo fmt -- --check && cargo clippy --locked --all-targets -- -D warnings && cargo audit && cargo test --locked)
(cd circle-appview && cargo test --locked --features shuttle --test shuttle_access_and_nonce)
```

### CI & `CATBIRD_INTEL_READ_TOKEN` Gating (`.github/workflows/nest-ci.yml`)

`nest-ci.yml` runs a container-free `static-checks` job (`rustfmt --edition 2021 --check` across `catbird/` and `circle-appview/`, plus `shellcheck` across `scripts/` and `ops/`) in parallel with the `test` matrix (`cargo clippy --locked --all-targets -- -D warnings` followed by `cargo test --locked`) for `catbird` and `circle-appview` on Rust `1.97.1` with PostgreSQL 16 (`127.0.0.1:5440`) and disposable Redis (`127.0.0.1:6390`, plus host `127.0.0.1:6379` for isolated OAuth upgrade spawns):

- `catbird/tests/intel_xrpc_proxy_tests.rs` exercises the live `catbird-intel` proxy against a real Bun `catbird-intel` server when `../../catbird-intel` is checked out beside `nest`.
- Because `joshlacal/catbird-intel` is a private repository, CI checks `secrets.CATBIRD_INTEL_READ_TOKEN` (`#73`): when present, CI clones `catbird-intel`, installs Bun `2.2.0`, and runs `bun install --frozen-lockfile`; when absent (e.g., public fork runs), the optional checkout steps are skipped cleanly without failing `cargo test`.

### Ignored Tests (`catbird/`)

`#[ignore]` marks tests requiring external processes or dedicated disposable stores. Do not add new `#[ignore]` tests when the disposable Postgres/Redis harness suffices:

```bash
cd catbird
LITE_PUSH_DISPOSABLE=1 \
  DATABASE_URL=postgres://postgres@127.0.0.1:5440/postgres \
  REDIS_URL=redis://127.0.0.1:6390 \
  CATBIRD_REQUEST_PUSH_TEST_DB=postgres://postgres@127.0.0.1:5440/postgres \
  cargo test --locked --test push_session_signout -- --include-ignored
```

| Test | Dependency |
|------|------------|
| `services::push::request_events::paired_harness::live_ds_worker_to_nest` | Paired `mls-ds` worker process launched from `mls-ds/e2e-tests` with `CATBIRD_REQUEST_PUSH_PAIRED_DIR` and `CATBIRD_REQUEST_PUSH_TEST_DB`. |
| `services::push::request_events::c32_paired_harness::live_ds_worker_to_nest_c32` | Same paired `mls-ds` harness (`C32` scenario). |
| `tests/c26_paired_nest.rs` (`live_c26_nest_proxy_worker`) | Companion process driven over stdin by `mls-ds` `c26_maximum_device_limits`. |
| `tests/push_session_signout.rs` (3 cases) | Disposable Postgres and Redis (`nest-ci.yml` runs this suite explicitly). |

## `catbird/` Gateway Architecture

```text
Catbird Client --[Bearer / catbird_session]--> catbird Gateway --[DPoP + PQ TLS]--> User PDS / Home mls-ds / catbird-intel
```

### Generic PDS Proxy, Header Forwarding, Intel & Moderation Intake

1. **Session & DPoP proxy:** Validates session cookie or bearer token against encrypted Redis/Valkey records (`AES-256-GCM`), refreshes expired upstream tokens using per-account DPoP nonces (`services/dpop_nonce_cache.rs`), signs the upstream PDS request with DPoP, and streams permitted upstream response headers and bodies.
2. **Per-call `x-atproto-bsky-topics` forwarding (`#71`):** Forwards client-supplied `x-atproto-bsky-topics` headers (validated and bounded up to **2 KiB**) on proxied XRPC calls to the user's PDS so feed generators and AppViews receive per-request topic hints without unbounded header amplification.
3. **`catbird-intel` XRPC proxy (`#66`):** Routes `blue.catbird.intel.*` and `blue.catbird.onboarding.*` XRPC requests to the internal `catbird-intel` service with bounded decompression, stream-concurrency semaphores, and BFF service/HMAC assertions (`tests/intel_xrpc_proxy_tests.rs`). *(Note: on `main` `03226fd22c22`, `blue.catbird.intel.getSpamLabels` proxying, live Intel spam-label wiring into push verdicts, and orphaned `chat_poll` row cleanup live on bookmark `agy/spam-labels-bridge-20261215` / `nest#76` pending local `main` sync.)*
4. **First-party Catbird moderation report intake (`#atproto_labeler`):** `handlers/moderation.rs` (backed by migration `20261213000000_catbird_moderation_reports.up.sql`) accepts first-party moderation reports targeted at Catbird's `#atproto_labeler` service alongside standard `atproto-proxy` forwarding. Set `MODERATION_LABELER_DID` to the account that runs Catbird's Ozone labeler to let private Circle and chat reports go there through the reporter's PDS. Every other outside labeler is still refused them.

### Encrypted Chat Proxy Path & MLS Resilience (`#75`)

MLS group sequencing and storage live in **`mls-ds`**, while `catbird` sits on the hot XRPC request path whenever chat routing is enabled (`mls.service_url` set, `chat.enabled`, or `CHAT_ENABLED=1`):

- **`CHAT_ENDPOINTS` (`45` NSIDs):** `handlers/atproto.rs::proxy_xrpc` routes every `blue.catbird.chat.*` NSID (except `defs`) through `MlsAuthService::proxy_clean_chat_request` (`services/mls_auth.rs`), minting a short-lived PDS `getServiceAuth` JWT (`lxm` = exact NSID) and forwarding `x-catbird-chat-device-id`. `services/service_auth.rs` refuses to mint tokens for any chat NSID outside the 45-method `CHAT_ENDPOINTS` allowlist (matching `blue.catbird.chat.authFull`; public unauthenticated `getInviteLinkPreview` and WebSocket `subscribeEvents` are intentionally excluded).
- **Declaration-first home-DS resolution (`#75`, `0d6ee40406cb`):** Both `resolve_user_push_delivery_service` (for `blue.catbird.push.registerKey`) and `resolve_user_mls_service_did` (for `getServiceAuth` across `blue.catbird.chat.*`, `blue.catbird.partridge.*`, and `com.atproto.space.*` LXMs) resolve the user's home delivery service primarily from their public PDS record `blue.catbird.chat.declaration/self` via credential-free `com.atproto.repo.getRecord` (no redirects, 10 s deadline, 64 KiB cap, strict decode). Malformed, unavailable, or disallowed declarations fail closed (`400 InvalidMlsServiceDid` or retryable `503 TemporarilyUnavailable`) rather than falling back to a stale DID-document `#atproto_mls` entry; deprecated `#atproto_mls` fallback occurs only on structured `RecordNotFound` (or when `CATBIRD_PUSH_DECLARATION_DELIVERY_SERVICES` is explicitly empty for push binding), with isolated caches between push allowlisting and `getServiceAuth`.
- **Canonical NSID & body fences:** `validate_proxy_lexicon` rejects uppercase authority segments or letter-case variants of policy-routed NSIDs (`is_non_canonical_policy_nsid`). `proxy_body_limit` enforces 16 MiB for `publishDirectRequest` / `publishDirectRequestKeys`, 64 KiB for `prepareDirectRequest` / `cancelDirectRequestPreparation`, and 10 MiB otherwise (`413 RequestTooLarge` before token minting). Upstream MLS error responses are normalized in `handlers/mls_proxy_response.rs`.

### Unified Push Notifications (`#72`, `#73`)

`catbird` owns all push delivery across social notifications, Bluesky DMs, and encrypted MLS wakes (`bluesky-push-notifier` is retired):

- **`services/push/` — APNs & FCM HTTP v1 Social/DM Pipeline (`#72`, `#73`):**
  - Delivers notifications over both **APNs** (`apns.rs`) and **service-account FCM HTTP v1** (`90efa9071cf9`) across social, Bluesky DM, and MLS push channels.
  - **Bot & suspected-spam preference filters (`#73`, `f6958dbf27d3`):** Exposes separate per-account notification preference booleans `filterAutomatedAccounts` (suppresses social pushes from accounts declaring automation) and `filterSuspectedSpam` (suppresses social pushes from actors carrying trusted spam labels).
  - **Engagement rollups & rich speaker delimitation (`#72`):** Supports retry-idempotent engagement rollups for likes and reposts (`20261213150000_push_engagement_rollups_and_avatars`), reaction subtitles, passive interruption levels, isolated thread IDs, and cached actor avatars.
  - **Bounded moderation checks:** Resolves viewer moderation per actor via one authenticated `getProfile` (`actor_moderation_verdict` cache) without paginating unbounded mute/block lists inside the worker.
- **`services/chat_poll/` — Bluesky DM Poller:** Polls `chat.bsky.convo.getLog` with adaptive activity intervals (`20261202000000_chat_poll_adaptive_activity`), catch-up holds, and per-PDS rate budgets when enabled.
- **`services/push/gateway.rs` — D2 MLS Push Gateway (`SealedWake` v2):**
  - `POST /xrpc/blue.catbird.push.registerKey` (session auth) stores the encrypted native APNs/FCM token and binds an opaque 256-bit `pushKey` to `(account DID, device ID, app ID, allowed mls-ds DID, auth_session_fingerprint)`. Keys follow session scope upgrades and are automatically revoked on session sign-out, `unregisterPush`, or account erasure.
  - `POST /xrpc/blue.catbird.push.deliver` (pre-auth IP limit `1,200/min`, ES256/ES256K `#atproto` DS JWT with body SHA-256 + single-use `jti`, 16 KiB body cap) accepts wake metadata (`applicationMessage`, `controlTransition`, `directRequest`, `welcome`, `group_join_fulfillment_needed`, `group_join_request_pending`, `deviceAdded`, plus optional ≤ 2,200-byte `ciphertext`) and seals a padded provider envelope via APNs or FCM HTTP v1.

### Circles Separation & `circle-appview/`

`catbird` holds **zero Circle business logic**: it forwards client-supplied `atproto-proxy` headers upstream to `circle-appview` (`did:web:circles.catbird.blue#atproto_circles`). All Circle indexing, `MemberRefreshCoordinator` coalescing, `SpaceLockManager` locking, STAR v0.2 / LtHash verification, and `#identity`/`#account` lifecycle purging live in [`circle-appview/`](circle-appview/README.md).

### OAuth Sign-In, Scope Upgrades (`#70`), and Partridge Scopes (`#74`)

1. **Login & repeated-callback replay (`services/oauth_callback_replay.rs`):** Single-flights `(state, code)` token exchanges and replays `302` redirects (without cookies) within 60 s so duplicate browser callbacks do not fail single-use codes.
2. **Upfront Spaces scopes (`services/spaces_probe.rs`):** On PDSes supporting AT Protocol Spaces, fresh sign-ins request `default_spaces_sign_in_scopes()` (Partridge encrypted-chat scopes + Circle Space scopes; overridden via `CATBIRD__OAUTH__SPACES_SIGN_IN_SCOPES`). `catmos-web` similarly bundles `default_catmos_upgrade_scopes()` upfront when `CATMOS_OAUTH_MAX_SCOPES` permits, falling back to `CATMOS_OAUTH_SCOPES` on `invalid_scope`. Catbird sign-ins on every server also request `default_extra_sign_in_scopes()` (handle, email and account status management, Web Tiles, Blacksky and Eurosky AppViews; overridden via `CATBIRD__OAUTH__EXTRA_SIGN_IN_SCOPES`), so sign-in asks for everything the app can use. Each `invalid_scope` refusal narrows the next request (`handlers/atproto.rs::sign_in_requests`): everything, then without the extra scopes, then without the Spaces scopes, then without either, then legacy.
3. **Progressive scope upgrade & retry supersede (`#70`, `d6f0be81c3c5`):** `POST /auth/upgrade` -> consent -> `/auth/upgrade/exchange` -> `/auth/upgrade/commit`. Retrying a scope upgrade supersedes an unfinished in-flight upgrade cleanly while keeping the existing session live until commit.
4. **Partridge Space scopes (`#74`, `models/oauth_upgrade.rs`):**
   - `PARTRIDGE_MAILBOX_SPACE_SCOPE`: `space:blue.catbird.partridge.mailbox?action=create&action=delete&action=read&action=update&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.circleOwnerState&collection=blue.catbird.partridge.device&collection=blue.catbird.partridge.epoch&collection=blue.catbird.partridge.epochMember&collection=blue.catbird.partridge.inviteLinkSecret&collection=blue.catbird.partridge.otcSession&collection=blue.catbird.partridge.ownerBatch&collection=blue.catbird.partridge.readState&collection=blue.catbird.partridge.virtualDevice&manage=create&manage=delete`
   - `PARTRIDGE_CONVERSATION_SPACE_SCOPE`: `space:blue.catbird.partridge.conversation?action=create&action=delete&action=read&action=update&authority=*&collection=blue.catbird.partridge.attachmentManifest&collection=blue.catbird.partridge.authorRedaction&collection=blue.catbird.partridge.batch&collection=blue.catbird.partridge.mek`
   - Create-only transparency repo scopes: `repo:blue.catbird.chat.device?action=create` and `repo:blue.catbird.chat.deviceRevocation?action=create`. Retired `blue.catbird.labyrinth.*` scopes are rejected.

### `catbird/` Source Layout

```text
catbird/src/
├── main.rs, lib.rs, error.rs, metrics.rs
├── config/mod.rs
├── bin/
│   ├── account_data.rs        # Operator CLI for account deletion & retention maintenance
│   └── session_migrate.rs     # Session-store migration utility
├── handlers/
│   ├── atproto.rs             # Generic PDS XRPC proxy, x-atproto-bsky-topics, chat & Intel routing
│   ├── chat_poll.rs           # Bluesky DM polling enrollment endpoints
│   ├── mls_proxy_response.rs  # Upstream mls-ds response normalization
│   ├── moderation.rs          # First-party Catbird moderation report intake (#atproto_labeler)
│   ├── oauth_upgrade.rs       # Progressive OAuth scope upgrade (with retry supersede)
│   ├── push.rs                # Social/DM push registration, filterAutomatedAccounts & filterSuspectedSpam prefs
│   ├── push_gateway.rs        # D2 MLS push gateway: registerKey, deliver
│   └── trends.rs              # blue.catbird.trends.getTopicPreviews: moderated trend preview candidates
├── middleware/                # Session auth, tower_governor rate limiting, request IDs
├── models/                    # API types and Partridge / Circle allowlisted OAuth scopes
├── routes/                    # Axum router definitions (/auth/*, /xrpc/*, /live, /ready)
└── services/                  # Petrel OAuth/CAB, DPoP nonce cache, Redis AES-GCM store, push (APNs + FCM v1), chat_poll, mls_auth, service_auth, spaces_probe, SSRF guards
```

## Production Deployment

- `catbird-nest-prod.service` runs on port `3006` (`3000` default in dev) via `doppler run --project catbird-nest --config prd` (`catbird-nest-dev.service` is retired/disabled).
- `catbird-circle-appview.service` runs `circle-appview` against PostgreSQL `circle_appview` (see [`circle-appview/README.md`](circle-appview/README.md)).
- Never hardcode or commit credentials, private keys, or tokens.
