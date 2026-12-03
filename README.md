# nest

Rust backend-for-frontend (BFF) gateway (`catbird`), blind push wake relay, and private Circles AppView (`circle-appview`) for Catbird.

## Workspace Components

- **`catbird/` (Confidential OAuth 2.1 Gateway & Push Relay):**
  - Acts as an optional confidential AT Protocol OAuth 2.1 + DPoP client storing encrypted upstream tokens in Valkey/Redis (`AES-256-GCM`).
  - Negotiates hybrid post-quantum outbound TLS (`X25519MLKEM768` preferred key share via `rustls` `aws-lc-rs`, `#48`).
  - Relays `SealedWake` v2 2,560-byte padded APNs/FCM wakes, encrypted group invite-link/join-request wakeups (`#46`), and adaptive `5s/15s/60s/300s` Bluesky chat polling (`#45`).
  - Enforces the 44-method clean-chat `authFull` `lxm` allowlist while retiring legacy v1 gateway-delegated chat tokens (`#47`; clients sign MLS requests directly with their device Ed25519 keys and `chat-dpop`).
- **`circle-appview/`:** Indexes and serves audience metadata for private Circles backed by AT Protocol Spaces (`circle-appview/PROTOCOL_20261112.md`).

## Documentation

- Gateway architecture: [NEST_ARCHITECTURE.md](NEST_ARCHITECTURE.md)
- Service configuration & development: [catbird/README.md](catbird/README.md) and [AGENTS.md](AGENTS.md)
- Security policy: [SECURITY.md](SECURITY.md)
