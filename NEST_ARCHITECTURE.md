# How Nest routes a Catbird request

`nest` contains two separate Rust/Axum services: the **`catbird/`** confidential OAuth BFF gateway (and unified push service) and the **`circle-appview/`** encrypted Circles AppView.

Apps using the gateway authenticate to `catbird` with an opaque Nest session identifier (`Authorization: Bearer` or `catbird_session` cookie). `catbird` holds encrypted upstream OAuth tokens in Redis/Valkey and uses `Petrel Rust` (Client Assertion Backend / CAB) to sign every upstream PDS request with Demonstration of Proof-of-Possession (DPoP). Clients using direct public OAuth talk directly to their Personal Data Server (PDS).

## Sign in, upgrade scopes, and proxy XRPC requests

1. **Sign-in & upfront Spaces scopes:** `catbird` submits a Pushed Authorization Request (PAR) to the user's PDS. When `services/spaces_probe.rs` detects an `#atproto_spaces`-capable PDS, sign-in requests `default_spaces_sign_in_scopes()` (`blue.catbird.partridge.*` encrypted-chat Space scopes and Circle Space scopes) upfront so enabling chat or Circles requires no second consent screen (`catmos-web` likewise bundles `default_catmos_upgrade_scopes()` upfront with `invalid_scope` fallback). Catbird sign-ins on every server also request `default_extra_sign_in_scopes()` (handle, email and account status management, Web Tiles, and the Blacksky and Eurosky AppViews). A server that refuses a request with `invalid_scope` gets the next narrower one, and the legacy scopes only last.
2. **Single-flight callback & session exchange:** `GET /auth/callback` deduplicates repeated browser callbacks per `(state, code)` (`services/oauth_callback_replay.rs`), stores the AES-256-GCM encrypted session in Redis/Valkey, and issues a one-use code redeemed at `POST /auth/exchange`.
3. **DPoP PDS proxy & `x-atproto-bsky-topics` forwarding (`#71`):** On `/xrpc/<method>`, `catbird` loads the session, refreshes tokens when needed using cached per-server DPoP nonces (`services/dpop_nonce_cache.rs`), forwards validated per-call `x-atproto-bsky-topics` headers (bounded up to **2 KiB**) alongside `atproto-proxy` and `atproto-accept-labelers`, and streams the upstream response. Outbound `reqwest` handshakes lead with hybrid post-quantum key share `X25519MLKEM768` (`rustls-pq`).
4. **Scope upgrade with retry supersede (`#70`):** `POST /auth/upgrade` -> consent -> `/auth/upgrade/exchange` -> `/auth/upgrade/commit` atomically swaps in expanded grants; starting a new upgrade attempt cleanly supersedes any unfinished upgrade flow while keeping the active session uninterrupted.
5. **Community intelligence & moderation intake (`#66`, `#atproto_labeler`):** `blue.catbird.intel.*` and `blue.catbird.onboarding.*` calls route to `catbird-intel` with BFF assertions and bounded streaming decompression, while `handlers/moderation.rs` records first-party moderation reports targeted at Catbird's `#atproto_labeler` service (`20261213000000_catbird_moderation_reports`).

## Route encrypted chat (`#74`, `#75`)

MLS sequencing and ephemeral ciphertext storage live in **`mls-ds`**, while `catbird` proxies the **45 authenticated `blue.catbird.chat.*` HTTP XRPC methods** (`CHAT_ENDPOINTS`, matching `blue.catbird.chat.authFull`) whenever chat routing is enabled:

- Resolves each account's home delivery service primarily from their public PDS record `blue.catbird.chat.declaration/self` (`#75`, failing closed on malformed or unavailable declarations and falling back to `#atproto_mls` only on `RecordNotFound`).
- Enforces pre-mint body limits (`16 MiB` direct-request publication, `64 KiB` direct-request preparation, `10 MiB` default), mints a short-lived PDS `getServiceAuth` JWT (`aud = <ds_did>#atproto_mls`, `lxm = <method>`), and forwards client device signatures and `x-catbird-chat-device-id` ([`catbird/src/services/mls_auth.rs`](catbird/src/services/mls_auth.rs)).

## Deliver social, DM, and MLS notifications (`#72`, `#73`)

`catbird` is the single push gateway for all Catbird notifications over **APNs** and **service-account FCM HTTP v1**:

- **Social push & anti-spam/bot preferences (`#72`, `#73`):** Consumes PostgreSQL push candidates, applies viewer moderation (`actor_moderation_verdict`) plus separate per-account `filterAutomatedAccounts` (declared automation) and `filterSuspectedSpam` (trusted spam labels) preferences, deduplicates like/repost bursts via retry-idempotent engagement rollups (`20261213150000_push_engagement_rollups_and_avatars`), and attaches reaction subtitles, passive interruption levels, isolated thread IDs, and cached actor avatars.
- **Bluesky DM polling:** `services/chat_poll/` polls `chat.bsky.convo.getLog` with adaptive activity intervals and per-PDS rate budgets.
- **D2 MLS blind push wakes (`SealedWake` v2):** Devices register native APNs/FCM tokens via `blue.catbird.push.registerKey` (bound to session fingerprint and declared home `mls-ds` DID) and pass the opaque `pushKey` to `mls-ds`. When `mls-ds` calls `blue.catbird.push.deliver` with an `#atproto`-signed JWT, `catbird` seals and pads the wake envelope for APNs or FCM HTTP v1 ([`catbird/src/services/push/gateway.rs`](catbird/src/services/push/gateway.rs)).

## Route encrypted Circle requests (`#69`)

`circle-appview/` is a standalone service (`did:web:circles.catbird.blue#atproto_circles`) with its own OAuth client identity; `catbird` holds zero Circle state and simply forwards `atproto-proxy` headers upstream through the user's PDS. Inside `circle-appview`, `MemberRefreshCoordinator` coalesces concurrent Space member refreshes over reused HTTP clients (`#69`), and `SpaceLockManager` serializes per-Space state transitions under `Shuttle`-verified concurrency invariants. See [`circle-appview/README.md`](circle-appview/README.md), [`circle-appview/PROTOCOL_20261112.md`](circle-appview/PROTOCOL_20261112.md), and [`circle-appview/IDENTITY_LIFECYCLE.md`](circle-appview/IDENTITY_LIFECYCLE.md).
