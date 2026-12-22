# Run the Nest gateway (`catbird/`)

`catbird/` is Catbird's confidential AT Protocol OAuth 2.1 BFF gateway (Client Assertion Backend / CAB + DPoP) and unified APNs / FCM HTTP v1 push notification service. Clients hold an opaque Nest session identifier; `catbird` stores AES-256-GCM encrypted upstream tokens in Redis or Valkey, refreshes tokens automatically, signs upstream PDS requests with DPoP over hybrid post-quantum TLS (`X25519MLKEM768`), forwards per-call `x-atproto-bsky-topics` headers (up to 2 KiB), proxies `blue.catbird.chat.*` and `blue.catbird.intel.*` XRPC calls, and ingests first-party `#atproto_labeler` moderation reports. Production code enforces `#![cfg_attr(not(test), forbid(unsafe_code))]`.

## Start a development instance

1. Place `Petrel` and `PetrelCatbird` beside the `nest` checkout at the commits pinned in [`../scripts/canonical-sibling-provenance.conf`](../scripts/canonical-sibling-provenance.conf) (Rust toolchain `1.97.1` in [`../.github/workflows/nest-ci.yml`](../.github/workflows/nest-ci.yml)). Optional live `catbird-intel` proxy integration tests also use a sibling `../../catbird-intel` Bun checkout when present (gated in CI via `CATBIRD_INTEL_READ_TOKEN`).
2. Start a local Redis or Valkey instance (`redis://127.0.0.1:6379` by default, or set `CATBIRD__REDIS__URL`).
3. From `catbird/`, copy `.env.example` to `.env` and set `SESSION_ENCRYPTION_KEY` to a persistent random 32-byte key (e.g., `openssl rand -base64 32`). Rotating this key invalidates existing sessions.
4. For OAuth sign-in, point `CATBIRD__OAUTH__PRIVATE_KEY_PATH` at a PKCS#8 PEM P-256 private key and set `CATBIRD__OAUTH__CLIENT_ID`, `CATBIRD__OAUTH__REDIRECT_URI`, and `CATBIRD__SERVER__BASE_URL` to match your OAuth client metadata and gateway origin.
5. For push workers and moderation intake, configure `CATBIRD__PUSH__DATABASE_URL` (PostgreSQL 16) plus APNs and/or service-account FCM HTTP v1 credentials (see `config/default.toml` and `.env.example`).
6. Start the gateway:

   ```sh
   cargo run --locked --bin catbird
   ```

`curl -fsS http://127.0.0.1:3000/live` returns `alive`. `curl -fsS http://127.0.0.1:3000/ready` verifies Redis connectivity and session-index reconciliation before returning `ready`. `GET /health` answers 503 with status `degraded` when Redis does not respond within 2 seconds. `/ready` also answers 503 (`push database not ready`) when a push database is configured and does not respond.

Helper binaries in `src/bin/`:
- `cargo run --locked --bin session_migrate`: one-off Redis/Valkey session-store migration utility.
- `cargo run --locked --bin account_data`: operator account-data inspection and retention utility.

## HTTP Surfaces

| Task | Endpoint | Behavior |
| --- | --- | --- |
| Start login | `GET` or `POST /auth/login` | Initiates PAR at the account's PDS (bundling Partridge & Circle `space:` scopes upfront on Spaces-capable PDSes). |
| Finish login | `GET /auth/callback`, `POST /auth/exchange` | Deduplicates repeated browser callbacks and exchanges the one-use code for a Nest session. |
| Inspect or end session | `GET /auth/session`, `POST /auth/logout` | Reads active session metadata or revokes the session and its bound MLS push wake keys. |
| Upgrade OAuth scopes | `POST /auth/upgrade`, `/auth/upgrade/exchange`, `/auth/upgrade/commit` | Requests allowlisted scopes (`blue.catbird.partridge.*`, Circle scopes); retries supersede unfinished flows (`#70`). |
| Proxy XRPC calls | `GET` or `POST /xrpc/<method>` | DPoP-proxies to the user's PDS (forwarding `atproto-proxy` and `x-atproto-bsky-topics` ≤ 2 KiB), routes the 44 `blue.catbird.chat.*` endpoints to the declared home `mls-ds` (`#75`), routes `blue.catbird.intel.*` / `blue.catbird.onboarding.*` to `catbird-intel`, and handles `#atproto_labeler` moderation report intake. |
| Social & DM push preferences | `/xrpc/app.bsky.notification.*` (`handlers/push.rs`) | Manages APNs/FCM device tokens, activity subscriptions, engagement rollups, and `filterAutomatedAccounts` / `filterSuspectedSpam` filters (`#72`, `#73`). |
| Register MLS push wake key | `POST /xrpc/blue.catbird.push.registerKey` | Binds an encrypted APNs/FCM token to the session and the user's declared `blue.catbird.chat.declaration/self` home DS, returning an opaque `pushKey`. |
| Deliver MLS push wake | `POST /xrpc/blue.catbird.push.deliver` | Verifies the calling DS's `#atproto` JWT and dispatches a padded `SealedWake` v2 notification via APNs or FCM HTTP v1. |
| OAuth client metadata & JWKS | `GET /.well-known/oauth-client-metadata`, `GET /.well-known/jwks.json` | Publishes confidential OAuth client metadata and public signing keys. |

## Verify a change

```sh
../scripts/check-canonical-sibling-provenance.sh catbird
cargo fmt -- --check
cargo clippy --locked
cargo test --locked
```

See [../NEST_ARCHITECTURE.md](../NEST_ARCHITECTURE.md) for end-to-end routing and [../AGENTS.md](../AGENTS.md) for disposable PostgreSQL/Redis integration commands and `circle-appview/` boundaries.
