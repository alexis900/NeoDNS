-- NeoDNS 0.1.0 initial schema.
-- Forward-only. Every table is owned by this repository.

CREATE TABLE zones (
    id uuid PRIMARY KEY,
    organization_id uuid NOT NULL,
    organization_slug text NOT NULL,
    name text NOT NULL,
    description text NOT NULL DEFAULT '',
    default_ttl integer NOT NULL DEFAULT 3600,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT zones_default_ttl_range CHECK (default_ttl BETWEEN 0 AND 604800),
    CONSTRAINT zones_name_not_empty CHECK (name <> '')
);

CREATE UNIQUE INDEX zones_organization_name_unique ON zones (organization_id, lower(name));

CREATE TABLE records (
    id uuid PRIMARY KEY,
    zone_id uuid NOT NULL REFERENCES zones (id) ON DELETE CASCADE,
    organization_id uuid NOT NULL,
    name text NOT NULL DEFAULT '@',
    type text NOT NULL,
    ttl integer,
    value text NOT NULL,
    priority integer,
    weight integer,
    port integer,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT records_ttl_range CHECK (ttl IS NULL OR ttl BETWEEN 0 AND 604800),
    CONSTRAINT records_priority_range CHECK (priority IS NULL OR priority BETWEEN 0 AND 65535),
    CONSTRAINT records_weight_range CHECK (weight IS NULL OR weight BETWEEN 0 AND 65535),
    CONSTRAINT records_port_range CHECK (port IS NULL OR port BETWEEN 0 AND 65535),
    CONSTRAINT records_name_not_empty CHECK (name <> ''),
    CONSTRAINT records_type_known CHECK (type IN ('A', 'AAAA', 'CNAME', 'MX', 'NS', 'SRV', 'TXT'))
);

CREATE INDEX records_zone_idx ON records (zone_id, lower(name), type);
CREATE INDEX records_organization_idx ON records (organization_id);

CREATE UNIQUE INDEX records_identity_unique ON records (
    zone_id,
    lower(name),
    type,
    value,
    priority,
    weight,
    port
) NULLS NOT DISTINCT;

CREATE TABLE login_requests (
    state_hash bytea PRIMARY KEY,
    nonce text NOT NULL,
    verifier_ciphertext bytea NOT NULL,
    verifier_nonce bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

CREATE INDEX login_requests_expiry_idx ON login_requests (expires_at);

CREATE TABLE auth_sessions (
    id uuid PRIMARY KEY,
    token_hash bytea NOT NULL UNIQUE,
    csrf_token text NOT NULL,
    subject_id uuid NOT NULL,
    organization_id uuid NOT NULL,
    organization_slug text NOT NULL,
    display_name text,
    email text,
    permissions jsonb NOT NULL DEFAULT '[]'::jsonb,
    aal smallint NOT NULL,
    amr jsonb NOT NULL DEFAULT '[]'::jsonb,
    tokens_ciphertext bytea NOT NULL,
    tokens_nonce bytea NOT NULL,
    access_expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoke_reason text
);

CREATE INDEX auth_sessions_expiry_idx ON auth_sessions (expires_at);
CREATE INDEX auth_sessions_subject_idx ON auth_sessions (subject_id);

CREATE TABLE audit_events (
    id bigserial PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    organization_id uuid NOT NULL,
    organization_slug text NOT NULL,
    actor_id uuid,
    actor_email text,
    action text NOT NULL,
    resource_type text NOT NULL,
    resource_id text,
    details jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_events_organization_idx
    ON audit_events (organization_id, occurred_at DESC);
CREATE INDEX audit_events_resource_idx
    ON audit_events (resource_type, resource_id);

-- The audit log is append-only by contract (AC-07 in NeoID). The hashed
-- integrity chain arrives in 0.2; this trigger already blocks rewrite.
CREATE FUNCTION audit_events_reject_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

CREATE TRIGGER audit_events_append_only
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_reject_mutation();
