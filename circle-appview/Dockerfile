# =============================================================================
# Circle AppView - Multi-stage Dockerfile
# =============================================================================

# Stage 1: Build
FROM rust:1.97.1-slim-bookworm@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3 AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy this service and the Petrel Rust sources it builds against. The crate
# names them as sibling path dependencies (../../Petrel/rust/..., and
# ../../PetrelCatbird/rust/petrel-catbird), and the record validator compiles
# in four PetrelCatbird lexicon documents, so the build context must be the
# directory holding nest/, Petrel/ and PetrelCatbird/. The whole Petrel/rust
# workspace is copied because Cargo loads every workspace member's manifest.
COPY Petrel/rust ./Petrel/rust
COPY PetrelCatbird/rust/petrel-catbird ./PetrelCatbird/rust/petrel-catbird
COPY PetrelCatbird/lexicons ./PetrelCatbird/lexicons
COPY nest/nest-security ./nest/nest-security
COPY nest/circle-appview ./nest/circle-appview

WORKDIR /app/nest/circle-appview

# Build the binary
RUN cargo build --release --locked

# Stage 2: Runtime
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

WORKDIR /app

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    ca-certificates \
    libssl3 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy the binary from builder (sqlx migrations are embedded in the binary)
COPY --from=builder /app/nest/circle-appview/target/release/circle-appview /app/circle-appview

# Create non-root user
RUN useradd -r -s /bin/false catbird
USER catbird

EXPOSE 3002

# Health check
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:3002/_health || exit 1

ENTRYPOINT ["/app/circle-appview"]
