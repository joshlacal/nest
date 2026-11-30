ALTER TABLE chat_poll_state
    DROP COLUMN IF EXISTS last_app_activity_at,
    DROP COLUMN IF EXISTS last_chat_activity_at;
