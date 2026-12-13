-- First-party Catbird moderation reports intake (`did:web:api.catbird.blue#atproto_labeler`)
-- Stores encrypted MLS chat (`chat.bsky.convo.defs#messageRef` / `#convoRef`) and Circle
-- (`com.atproto.repo.strongRef` / `com.atproto.admin.defs#repoRef`) reports strictly inside
-- Catbird infrastructure without forwarding private identifiers to third-party labelers.

CREATE TABLE IF NOT EXISTS catbird_moderation_reports (
    id              BIGSERIAL PRIMARY KEY,
    reported_by     TEXT NOT NULL,
    reason_type     TEXT NOT NULL,
    reason          TEXT,
    subject         JSONB NOT NULL,
    subject_type    TEXT NOT NULL,
    subject_did     TEXT,
    subject_uri     TEXT,
    subject_cid     TEXT,
    convo_id        TEXT,
    message_id      TEXT,
    mod_tool        JSONB,
    auth_mode       TEXT NOT NULL CHECK (auth_mode IN ('gateway_session', 'service_jwt')),
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'escalated', 'resolved')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_catbird_moderation_reports_status_created_at
    ON catbird_moderation_reports (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_catbird_moderation_reports_subject_did
    ON catbird_moderation_reports (subject_did)
    WHERE subject_did IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_catbird_moderation_reports_reported_by
    ON catbird_moderation_reports (reported_by, created_at DESC);
