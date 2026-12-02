-- Preview validation is delivered as an agent command.
-- Forward-only.

ALTER TABLE dns_agent_commands
    DROP CONSTRAINT IF EXISTS dns_agent_commands_kind_check;

ALTER TABLE dns_agent_commands
    ADD CONSTRAINT dns_agent_commands_kind_check
    CHECK (kind IN ('rollback', 'reload', 'notify', 'validate'));
