-- Per-zone SOA/NS options and immutable zone configuration history.
-- Forward-only.

ALTER TABLE zones
    ADD COLUMN primary_ns text,
    ADD COLUMN admin_email text,
    ADD COLUMN soa_refresh integer,
    ADD COLUMN soa_retry integer,
    ADD COLUMN soa_expire integer,
    ADD COLUMN soa_minimum integer,
    ADD COLUMN ns text[];

ALTER TABLE zones
    ADD CONSTRAINT zones_primary_ns_len
        CHECK (primary_ns IS NULL OR length(primary_ns) BETWEEN 1 AND 253),
    ADD CONSTRAINT zones_admin_email_len
        CHECK (admin_email IS NULL OR length(admin_email) BETWEEN 1 AND 253),
    ADD CONSTRAINT zones_soa_refresh_range
        CHECK (soa_refresh IS NULL OR soa_refresh BETWEEN 1 AND 2147483647),
    ADD CONSTRAINT zones_soa_retry_range
        CHECK (soa_retry IS NULL OR soa_retry BETWEEN 1 AND 2147483647),
    ADD CONSTRAINT zones_soa_expire_range
        CHECK (soa_expire IS NULL OR soa_expire BETWEEN 1 AND 2147483647),
    ADD CONSTRAINT zones_soa_minimum_range
        CHECK (soa_minimum IS NULL OR soa_minimum BETWEEN 0 AND 604800),
    ADD CONSTRAINT zones_ns_len
        CHECK (ns IS NULL OR cardinality(ns) BETWEEN 1 AND 50);

CREATE TABLE zone_config_revisions (
    id bigserial PRIMARY KEY,
    zone_id uuid NOT NULL REFERENCES zones (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    action text NOT NULL CHECK (action IN ('created', 'updated', 'restored')),
    restored_from bigint REFERENCES zone_config_revisions (id),
    config jsonb NOT NULL CHECK (jsonb_typeof(config) = 'object'),
    config_hash text NOT NULL CHECK (config_hash ~ '^[0-9a-f]{64}$'),
    actor_id uuid,
    actor_email text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT zone_config_revisions_restore CHECK (
        (action = 'restored' AND restored_from IS NOT NULL)
        OR (action <> 'restored' AND restored_from IS NULL)
    )
);

CREATE INDEX zone_config_revisions_zone_idx
    ON zone_config_revisions (zone_id, created_at DESC, id DESC);
CREATE INDEX zone_config_revisions_org_idx
    ON zone_config_revisions (organization_id, zone_id);

COMMENT ON COLUMN zones.primary_ns IS
    'Per-zone SOA primary NS; NULL inherits the installation value.';
COMMENT ON COLUMN zones.admin_email IS
    'Per-zone SOA RNAME; NULL inherits the installation value.';
COMMENT ON COLUMN zones.soa_minimum IS
    'SOA minimum / negative TTL; NULL uses the default.';
COMMENT ON COLUMN zones.ns IS
    'Explicit apex NS list; NULL inherits the installation NS.';
COMMENT ON TABLE zone_config_revisions IS
    'Append-only zone configuration history; restoring creates a new revision.';
