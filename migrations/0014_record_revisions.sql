-- Record revision history with restore support.
-- Forward-only.

CREATE TABLE record_revisions (
    id bigserial PRIMARY KEY,
    record_id uuid NOT NULL,
    zone_id uuid NOT NULL REFERENCES zones (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision > 0),
    action text NOT NULL CHECK (action IN ('created', 'updated', 'deleted', 'restored')),
    snapshot jsonb NOT NULL,
    actor_id uuid,
    actor_email text,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (record_id, revision)
);

CREATE INDEX record_revisions_zone_idx
    ON record_revisions (zone_id, occurred_at DESC, revision DESC);
CREATE INDEX record_revisions_record_idx
    ON record_revisions (record_id, revision DESC);

COMMENT ON TABLE record_revisions IS
    'Immutable per-record history. Zone deletion cascades; global audit keeps the deletion event.';
