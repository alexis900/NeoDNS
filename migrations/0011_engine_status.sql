-- Engine status reported by the agent and publication freeze controls.
-- Forward-only.

ALTER TABLE dns_agents
    ADD COLUMN status jsonb,
    ADD COLUMN status_updated_at timestamptz,
    ADD COLUMN frozen_at timestamptz,
    ADD COLUMN frozen_by uuid,
    ADD COLUMN freeze_reason text;

ALTER TABLE dns_agents
    ADD CONSTRAINT dns_agents_freeze_reason_len
    CHECK (freeze_reason IS NULL OR length(freeze_reason) BETWEEN 1 AND 500);

COMMENT ON COLUMN dns_agents.status IS
    'Last BIND status reported by the agent: version, raw rndc status and per-zone serials.';
COMMENT ON COLUMN dns_agents.frozen_at IS
    'When set, the server refuses to deliver new snapshots until it is cleared.';
