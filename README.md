# Nest

This repository contains the Catbird OAuth gateway and the Circle AppView. They run as separate Rust services and use the Petrel and PetrelCatbird SDKs from sibling checkouts.

| Service | Use it for | Start here |
| --- | --- | --- |
| `catbird/` | Sign a client into its PDS, manage gateway sessions, proxy XRPC requests and deliver notifications. For encrypted chat wakes, Nest accepts signed requests from the delivery service and seals the payload for APNs or FCM. | [Run the gateway](catbird/README.md) · [Request routing](NEST_ARCHITECTURE.md) |
| `circle-appview/` | Index and serve audience metadata for private Circles backed by AT Protocol Spaces. The AppView uses its own OAuth client identity. | [Circle protocol](circle-appview/PROTOCOL_20261112.md) · [Identity lifecycle](circle-appview/IDENTITY_LIFECYCLE.md) |

For release dependency checks, chat proxy policy and the push worker, see the [maintainer guide](AGENTS.md). For backups or vulnerability reports, see the [database backup guide](ops/backups/README.md) and [security policy](SECURITY.md).
