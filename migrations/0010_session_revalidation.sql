-- Session revalidation against NeoID.
-- Forward-only. Existing sessions are treated as revalidated at creation time;
-- their first authenticated request after the configured TTL revalidates them.

ALTER TABLE auth_sessions
    ADD COLUMN revalidated_at timestamptz NOT NULL DEFAULT now();

COMMENT ON COLUMN auth_sessions.revalidated_at IS
    'Last successful UserInfo revalidation (or a deferred attempt during a provider outage).';
