ALTER TABLE actor_moderation_verdict
    DROP COLUMN IF EXISTS avatar_url;

DROP INDEX IF EXISTS idx_push_engagement_rollups_updated_at;
DROP TABLE IF EXISTS push_engagement_rollups;
