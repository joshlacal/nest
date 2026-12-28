-- no-transaction
CREATE INDEX CONCURRENTLY IF NOT EXISTS circle_records_active_top_level_feed_idx
    ON circle_records (space_uri, indexed_at DESC, uri DESC)
    WHERE parent_uri IS NULL
      AND deleted_at IS NULL
      AND NOT stale_key
      AND collection IN ('app.bsky.feed.post', 'blue.catbird.circle.post');
