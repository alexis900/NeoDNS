-- Immutable engine settings revisions. Forward-only.

CREATE TABLE dns_settings_revisions (
    id bigserial PRIMARY KEY,
    engine text NOT NULL CHECK (engine ~ '^[a-z][a-z0-9_-]{0,31}$'),
    action text NOT NULL CHECK (action IN ('created', 'updated', 'restored')),
    restored_from bigint REFERENCES dns_settings_revisions (id),
    config jsonb NOT NULL,
    config_hash text NOT NULL CHECK (config_hash ~ '^[0-9a-f]{64}$'),
    actor_id uuid,
    actor_email text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT dns_settings_revisions_restore CHECK (
        (action = 'restored' AND restored_from IS NOT NULL)
        OR (action <> 'restored' AND restored_from IS NULL)
    )
);

CREATE INDEX dns_settings_revisions_engine_idx
    ON dns_settings_revisions (engine, created_at DESC, id DESC);

COMMENT ON TABLE dns_settings_revisions IS
    'Append-only engine settings history; restoring creates a new revision.';
