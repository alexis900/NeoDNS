-- Agent liveness and per-zone publication history.

CREATE TABLE dns_agents (
    engine text PRIMARY KEY CHECK (engine ~ '^[a-z][a-z0-9_-]{0,31}$'),
    agent_version text,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    refresh_requested_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE dns_publication_events (
    id uuid PRIMARY KEY,
    engine text NOT NULL CHECK (engine ~ '^[a-z][a-z0-9_-]{0,31}$'),
    zone_id uuid NOT NULL REFERENCES zones (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    version text NOT NULL CHECK (length(version) BETWEEN 1 AND 128),
    state text NOT NULL CHECK (state IN ('pending', 'applied', 'failed')),
    error text CHECK (error IS NULL OR length(error) <= 2000),
    occurred_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX dns_publication_events_engine_idx
    ON dns_publication_events (engine, occurred_at DESC);
CREATE INDEX dns_publication_events_zone_idx
    ON dns_publication_events (zone_id, occurred_at DESC);
