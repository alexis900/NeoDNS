-- DNS publication state per engine and zone.

CREATE TABLE dns_publications (
    id uuid PRIMARY KEY,
    engine text NOT NULL CHECK (engine ~ '^[a-z][a-z0-9_-]{0,31}$'),
    zone_id uuid NOT NULL REFERENCES zones (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    version text NOT NULL CHECK (length(version) BETWEEN 1 AND 128),
    state text NOT NULL CHECK (state IN ('pending', 'applied', 'failed')),
    applied_at timestamptz,
    error text CHECK (error IS NULL OR length(error) <= 2000),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (engine, zone_id)
);

CREATE INDEX dns_publications_engine_idx
    ON dns_publications (engine, state, updated_at DESC);
CREATE INDEX dns_publications_zone_idx
    ON dns_publications (zone_id);
