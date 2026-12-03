# Nest Architecture: The Catbird Gateway

**Nest** is a Rust-based "Backend for Frontend" (BFF) gateway for the Catbird iOS application. It acts as a **Confidential OAuth Client** option for Petrel.

## 1. Role in the Ecosystem

Nest is an *optional* infrastructure component. Petrel (the iOS library) can operate in three modes:
1.  **Legacy:** Direct Password Auth (Direct to PDS).
2.  **Public:** Direct OAuth (Direct to PDS).
3.  **Confidential (Nest):** Proxied OAuth (via Nest).

This document details the architecture of the **Confidential** path.

## 2. Core Objectives

1.  **Confidential Authentication:**
    *   Nest acts as the OAuth Client.
    *   It manages the **ATProto Refresh Token** securely on the server side (Redis).
    *   It handles **DPoP** signatures for upstream requests.
    *   The iOS client receives a **Session Artifact** (Cookie or Reference Token).

2.  **Session Stability:**
    *   Solves "flaky logout" issues.
    *   Nest manages the precise lifecycle of the ATProto session.

3.  **Content Enrichment:**
    *   Nest inspects JSON responses from the PDS.
    *   It handles "nuclear blocks" or other complex states by injecting metadata into the JSON stream before it reaches the iOS app.

## 3. Technology Stack

*   **Language:** Rust (Axum, Tokio).
*   **AT Protocol** uses Petrel Rust for OAuth, identity and XRPC. PetrelCatbird supplies the generated Catbird lexicon types.
*   **Storage:** Redis (Session Store).

## 4. Architecture Components

### A. The "Smart" Gateway

```mermaid
graph LR
    iOS[Catbird iOS] -- Session Cookie --> Nest[Nest Gateway]
    Nest -- DPoP + Access Token --> PDS[User PDS]
```

**Request Flow:**

1.  **Incoming:** `GET /xrpc/app.bsky.feed.getPostThread` (with Session Cookie).
2.  **Nest Auth:** Validates Cookie against Redis.
3.  **Nest Upstream:**
    *   Retrieves ATProto Access Token from Redis.
    *   Refreshes if necessary (using backend DPoP key).
    *   Forwards request to PDS with correct ATProto headers.
4.  **Nest Enrichment:**
    *   Intercepts PDS response.
    *   Injects custom fields (e.g., `catbirdContext`).
5.  **Response:** Returns modified JSON to iOS.

### B. Authentication Flow

1.  **Login:**
    *   iOS requests Login URL from Nest.
    *   Nest generates PAR, returns PDS Authorization URL.
    *   User authenticates at PDS.
2.  **Callback:**
    *   PDS redirects to Nest.
    *   Nest performs Token Exchange (Private Key JWT).
    *   Nest creates Session (Redis).
    *   Nest redirects to iOS (`catbird://...`) with Session Cookie/Token.

### C. Chat Proxy and MLS Push Gateway

*   **Chat:** `blue.catbird.chat.*` requests go to the MLS delivery service with a PDS-issued service-auth token per request (`lxm` allowlist `CHAT_ENDPOINTS`, per-procedure body limits). Legacy `blue.catbird.mlsChat.*` is not intercepted.
*   **D2 Push Gateway:** devices register native tokens through `blue.catbird.push.registerKey`; the delivery service wakes them through `blue.catbird.push.deliver` with metadata-only payloads (`wakeKind` includes `directRequest`), and Nest writes the only display text.
*   **Scope upgrades:** `/auth/upgrade` → `/auth/upgrade/exchange` → `/auth/upgrade/commit` grants allowlisted scopes, including the explicit Labyrinth Space scopes that replace the retired `manage=`-only and `authority=*`-only forms.

Exact routing, limits, wake semantics and scope strings: [AGENTS.md](AGENTS.md).

## 5. Security

*   **Client vs Gateway:** The iOS client is "dumb". It does not hold the Refresh Token. It holds a session identifier for the Gateway.
*   **DPoP:** Handled entirely by Nest.

## 6. Circles (Nest Holds NO Circle Role)

Nest holds **zero Circle role**. Nest is solely a confidential OAuth gateway and generic `/*lexicon` proxy:
*   Nest **does not** create Circles, track membership, or coordinate Space administration (Space operations are direct between the client and the user's PDS via `com.atproto.space.*` and `com.atproto.memberspace.*`).
*   Nest **does not** hold Circle projections, access leases, or an outbox.
*   Nest **does not** mint client attestations for the AppView (the standalone Circle AppView is its own OAuth confidential client and mints its own attestations).
*   Nest **does not** bridge push notifications for Circles (Circle push is content-free and delivered directly by the AppView).

Nest's only relevance to Circles is that its generic `/*lexicon` proxy forwards a client-supplied `atproto-proxy` header upstream, which is how clients route reads to the standalone Circle AppView (`did:web:circles.catbird.blue#atproto_circles`).

## 4. Catbird 1.0 MLS, Push & Post-Quantum Transport Updates (December 2026)

- **Direct `chat-dpop` MLS Auth:** Legacy v1 Nest-minted MLS chat tokens are retired (`#47`). Clients authenticate to their home `mls-ds` using standard AT Protocol service auth / `chat-dpop` and per-device Ed25519 request signatures across the 44 `authFull` endpoints (including encrypted group invite links and join requests, `#46`).
- **Blind Push Wakes (`SealedWake` v2):** Nest seals 2,560-byte padded `SealedWake` v2 payloads before handing them to APNs/FCM, so the push providers cannot see MLS conversation metadata (Nest itself builds the sealed header from the conversation ID, generation, sequence and epoch, and never sees message plaintext), alongside adaptive `5s/15s/60s/300s` Bluesky DM polling (`#45`).
- **Hybrid Post-Quantum Outbound TLS:** Outbound `reqwest`/`rustls` connections lead TLS 1.3 handshakes with the `X25519MLKEM768` hybrid post-quantum key share (`#48`).
