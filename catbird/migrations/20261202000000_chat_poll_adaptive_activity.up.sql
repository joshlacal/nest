-- Track recent chat and app activity so polling stays fast during active
-- conversations and smoothly decays through warm -> idle -> cold tiers.
ALTER TABLE chat_poll_state
    ADD COLUMN last_chat_activity_at TIMESTAMPTZ,
    ADD COLUMN last_app_activity_at TIMESTAMPTZ DEFAULT NOW();
