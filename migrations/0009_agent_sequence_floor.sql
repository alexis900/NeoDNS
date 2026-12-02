-- External monotonic floor for agent-confirmed releases.
ALTER TABLE dns_agents
    ADD COLUMN max_confirmed_sequence bigint NOT NULL DEFAULT 0,
    ADD COLUMN max_confirmed_release text;

ALTER TABLE dns_agents
    ADD CONSTRAINT dns_agents_max_confirmed_release_len
    CHECK (max_confirmed_release IS NULL OR length(max_confirmed_release) BETWEEN 1 AND 256);
