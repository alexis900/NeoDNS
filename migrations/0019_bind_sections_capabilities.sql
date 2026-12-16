-- Structured engine options and agent capabilities. Forward-only.

ALTER TABLE dns_settings
    ADD COLUMN bind_options jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE dns_settings
    ADD CONSTRAINT dns_settings_bind_options_object
    CHECK (jsonb_typeof(bind_options) = 'object');

ALTER TABLE dns_agents
    ADD COLUMN capabilities jsonb;

ALTER TABLE dns_agents
    ADD CONSTRAINT dns_agents_capabilities_object
    CHECK (capabilities IS NULL OR jsonb_typeof(capabilities) = 'object');

COMMENT ON COLUMN dns_settings.bind_options IS
    'Structured engine options split into stable sections (options, security, logging, statistics, dnssec, views).';
COMMENT ON COLUMN dns_agents.capabilities IS
    'Engine version and option sections supported by the agent, reported through the heartbeat.';
