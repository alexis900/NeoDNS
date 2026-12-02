-- One-shot commands delivered to the agent through the heartbeat channel.
-- Forward-only.

CREATE TABLE dns_agent_commands (
    id uuid PRIMARY KEY,
    engine text NOT NULL CHECK (engine ~ '^[a-z][a-z0-9_-]{0,31}$'),
    kind text NOT NULL CHECK (kind IN ('rollback', 'reload', 'notify')),
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    state text NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'running', 'done', 'failed')),
    requested_by uuid,
    requested_email text,
    created_at timestamptz NOT NULL DEFAULT now(),
    claimed_at timestamptz,
    completed_at timestamptz,
    result text CHECK (result IS NULL OR length(result) <= 4000)
);

CREATE INDEX dns_agent_commands_pending_idx
    ON dns_agent_commands (engine, state, created_at);
CREATE INDEX dns_agent_commands_engine_idx
    ON dns_agent_commands (engine, created_at DESC);
