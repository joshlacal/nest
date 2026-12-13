CREATE TABLE IF NOT EXISTS push_engagement_rollups (
    recipient_did TEXT NOT NULL,
    collapse_key TEXT NOT NULL,
    notification_type TEXT NOT NULL,
    subject_uri TEXT NOT NULL,
    latest_actor_did TEXT NOT NULL,
    latest_actor_label TEXT NOT NULL,
    previous_actor_did TEXT,
    previous_actor_label TEXT,
    seen_event_cids TEXT[] NOT NULL DEFAULT '{}',
    actor_count INTEGER NOT NULL DEFAULT 1,
    auth_generation BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (recipient_did, collapse_key)
);

CREATE INDEX IF NOT EXISTS idx_push_engagement_rollups_updated_at
    ON push_engagement_rollups (updated_at);

ALTER TABLE actor_moderation_verdict
    ADD COLUMN IF NOT EXISTS avatar_url TEXT;
