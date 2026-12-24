-- One row for each running Circle story. The service's half of a story's key is
-- in a file outside this database (src/story_halves.rs), which the row names.
-- Copies of this table, backups included, open nothing.
CREATE TABLE circle_story_halves (
    story_uri TEXT PRIMARY KEY,
    space_uri TEXT NOT NULL REFERENCES circles(space_uri) ON DELETE CASCADE,
    owner_did TEXT NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    -- NULL once the story was deleted. The row stays until the story ends, so
    -- that nobody can use the address again.
    file_id UUID UNIQUE,
    -- Whether the story's record was seen. Before that, a missing record means
    -- only that the owner hasn't published it yet, for some minutes after
    -- stored_at.
    published BOOLEAN NOT NULL DEFAULT false,
    -- Whether a full list of the owner's records lacked the story before it was
    -- seen. If it isn't seen in those minutes either, it was deleted.
    missing BOOLEAN NOT NULL DEFAULT false,
    stored_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX circle_story_halves_space_idx ON circle_story_halves (space_uri);
CREATE INDEX circle_story_halves_owner_idx ON circle_story_halves (owner_did);
CREATE INDEX circle_story_halves_ends_at_idx ON circle_story_halves (ends_at);
