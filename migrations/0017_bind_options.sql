-- Engine options that used to live in the BIND agent configuration.
-- Forward-only.

ALTER TABLE dns_settings
    ADD COLUMN allow_query text[] NOT NULL DEFAULT ARRAY['any']::text[],
    ADD COLUMN listen_on_v6 boolean NOT NULL DEFAULT false,
    ADD COLUMN port integer NOT NULL DEFAULT 53,
    ADD COLUMN options_configured boolean NOT NULL DEFAULT false;

ALTER TABLE dns_settings
    ADD CONSTRAINT dns_settings_allow_query_len
    CHECK (cardinality(allow_query) <= 50),
    ADD CONSTRAINT dns_settings_port_range
    CHECK (port BETWEEN 1 AND 65535);

COMMENT ON COLUMN dns_settings.allow_query IS
    'BIND allow-query ACL entries; empty means none.';
COMMENT ON COLUMN dns_settings.listen_on_v6 IS
    'Whether the engine listens on IPv6.';
COMMENT ON COLUMN dns_settings.port IS
    'UDP/TCP port used by the engine; BIND default is 53.';
COMMENT ON COLUMN dns_settings.options_configured IS
    'False until an operator saves the new engine options; before that the agent uses its local fallback.';
