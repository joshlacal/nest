# Run the Nest gateway

Nest is an optional confidential OAuth client for Catbird. The app holds a Nest session identifier. Nest stores the upstream tokens in Redis or Valkey, refreshes them and signs requests to the user’s personal data server (PDS).

## Start a development instance

1. Place Petrel and PetrelCatbird beside the Nest checkout. Both services in this repository use the Rust packages in those siblings. CI pins their revisions and uses Rust 1.97.1. [Sibling revisions](../scripts/canonical-sibling-provenance.conf) · [CI workflow](../.github/workflows/nest-ci.yml)
2. Start a development Redis or Valkey instance. The checked-in defaults use `redis://127.0.0.1:6379`. For a different address, set `CATBIRD__REDIS__URL`.
3. From the repository root, run `cd catbird`. For a fresh checkout, copy `.env.example` to `.env`. Set `SESSION_ENCRYPTION_KEY` to a persistent, randomly generated 32-byte key. For example, `openssl rand -base64 32` produces an accepted value. Replacing this key invalidates existing sessions.
4. To enable sign-in, set `CATBIRD__OAUTH__PRIVATE_KEY_PATH` to a P-256 private key in PKCS#8 PEM format. Set `CATBIRD__OAUTH__CLIENT_ID`, `CATBIRD__OAUTH__REDIRECT_URI` and `CATBIRD__SERVER__BASE_URL` to match your client metadata and gateway origin. The process can listen without a signing key, but cannot serve OAuth sign-ins.
5. Start the gateway:

   ```sh
   cargo run --locked --bin catbird
   ```

With the default host and port, `curl -fsS http://127.0.0.1:3000/live` returns `alive`. Use `curl -fsS http://127.0.0.1:3000/ready` to check the Redis connection and session index reconciliation. It returns `ready` once both checks pass.

Configuration loads from `config/default.toml`, then optional `config/local.toml`, then environment overrides. The gateway loads a local `.env` file. Push delivery has its own PostgreSQL and provider settings. [Default configuration](config/default.toml) · [Environment example](.env.example)

## Use the gateway

| Task | Endpoint | Result |
| --- | --- | --- |
| Start login | `GET` or `POST /auth/login` | Starts authorization at the account’s PDS. |
| Finish login | `GET /auth/callback`, `POST /auth/exchange` | Completes authorization. Clients using the exchange flow redeem the one-use code for a Nest session. |
| Inspect or end a session | `GET /auth/session`, `POST /auth/logout` | Reads the current session or signs it out. |
| Request more permissions | `POST /auth/upgrade`, `/auth/upgrade/exchange`, `/auth/upgrade/commit` | Activates a session with the approved scopes after commit. |
| Call an XRPC method | `GET` or `POST /xrpc/<method>` | Routes the named query or procedure. Send the Nest session as a bearer token or the `catbird_session` cookie. |
| Register a device for encrypted chat wakes | `POST /xrpc/blue.catbird.push.registerKey` | Returns an opaque push key for the device to register with its delivery service. |
| Send a wake from a delivery service | `POST /xrpc/blue.catbird.push.deliver` | Accepts a signed delivery-service request. Nest handles the native provider token and provider payload. |
| Read client metadata or signing keys | `GET /.well-known/oauth-client-metadata`, `GET /.well-known/jwks.json` | Returns the gateway’s OAuth client description or public keys. |

The [architecture guide](../NEST_ARCHITECTURE.md) describes chat routing and Circle ownership. For permission strings, push bindings and database-backed test prerequisites, see the [maintainer guide](../AGENTS.md).

## Check a change

From `catbird/`, run `cargo fmt --check`, `cargo clippy --locked` and `cargo test --locked`. The maintainer guide lists the separate paired-service and database tests. Use a disposable database for those tests.
