-- Option 5A Atmosphere Groups founder admission ledger & per-DID quota tracking
-- (`POST /xrpc/blue.catbird.chat.requestWorkspaceAdmission`).
-- Stores issued short-lived `org.atgrp.internal.redeemAdmission` JWT metadata (never tokens)
-- so Nest enforces atomic per-DID creation quotas in PostgreSQL.

CREATE TABLE IF NOT EXISTS workspace_admissions (
    id              BIGSERIAL PRIMARY KEY,
    account_did     TEXT NOT NULL,
    group_host_did  TEXT NOT NULL,
    issuer_did      TEXT NOT NULL,
    jti             TEXT NOT NULL UNIQUE,
    auth_mode       TEXT NOT NULL CHECK (auth_mode IN ('gateway_session', 'service_jwt')),
    issued_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workspace_admissions_did_issued_at
    ON workspace_admissions (account_did, issued_at DESC);

CREATE INDEX IF NOT EXISTS idx_workspace_admissions_did_host_issued_at
    ON workspace_admissions (account_did, group_host_did, issued_at DESC);
