# How Nest routes a Catbird request

Nest acts as a confidential OAuth client for apps that use its gateway. The app authenticates to Nest with a session identifier. Nest holds the OAuth credentials and uses Petrel to sign each upstream request with Demonstration of Proof-of-Possession (DPoP). Clients using direct OAuth connect to their personal data server (PDS) themselves.

## Sign in and use a session

1. The app opens the login flow. Nest starts a pushed authorization request and the user grants consent at their PDS.
2. On the callback, Nest exchanges the authorization code and stores the session in Redis or Valkey. In the exchange flow the app receives a short-lived code, which it redeems at `POST /auth/exchange`.
3. The app calls `/xrpc/<method>` with its Nest session in the `Authorization: Bearer` header or `catbird_session` cookie. Nest resolves the session, refreshes the upstream token when needed, signs the request and returns the upstream response. The generic proxy forwards allowed response headers and supports streaming.
4. If a feature needs additional OAuth scopes, the client starts the upgrade flow. The original session stays usable until the client commits the approved replacement.

The gateway’s outbound reqwest client prefers the hybrid TLS key exchange `X25519MLKEM768`. APNs and PostgreSQL use separate clients. [Gateway dependencies](catbird/Cargo.toml)

## Route encrypted chat

Clients can call their home MLS (Messaging Layer Security) delivery service directly. When chat proxy routing is enabled, Nest can also forward `blue.catbird.chat.*` requests to the configured delivery service using a short-lived service-auth token obtained from the user’s PDS. The token is bound to the destination and allowed method. Device-signed request material comes from the client. The proxy has separate body limits for direct-request preparation and publication. [Chat proxy](catbird/src/services/mls_auth.rs)

## Deliver notifications

The social push worker consumes candidates from PostgreSQL, applies the account’s preferences and moderation state, and sends eligible notifications. A separate chat polling worker reads Bluesky direct-message updates when polling is enabled and its release gate is open.

For encrypted Catbird chats, each device registers its native APNs or FCM token at Nest and gives its delivery service an opaque push key. The delivery service sends Nest a signed wake request using that key. In the default sealed mode Nest encrypts and pads the wake before forwarding it to the provider. The device opens it to determine what to fetch. [Push gateway](catbird/src/services/push/gateway.rs) · [Worker and push settings](AGENTS.md)

## Route Circle requests

The Circle AppView is a separate service in this repository with its own OAuth client. The Nest gateway forwards the client’s `atproto-proxy` header when routing an XRPC request through the PDS to the Circle AppView. Circle projections, leases and lifecycle processing belong to the AppView. [Circle protocol](circle-appview/PROTOCOL_20261112.md) · [Identity lifecycle](circle-appview/IDENTITY_LIFECYCLE.md)
