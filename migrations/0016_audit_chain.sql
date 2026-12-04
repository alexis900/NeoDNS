-- SHA-256 hash chain for the append-only audit log.
-- Forward-only.

ALTER TABLE audit_events
    ADD COLUMN prev_hash bytea,
    ADD COLUMN hash bytea;

CREATE TABLE audit_chain_head (
    id smallint PRIMARY KEY CHECK (id = 1),
    last_event_id bigint NOT NULL DEFAULT 0,
    last_hash bytea NOT NULL
);

INSERT INTO audit_chain_head (id, last_event_id, last_hash)
VALUES (1, 0, ''::bytea)
ON CONFLICT (id) DO NOTHING;

CREATE UNIQUE INDEX audit_events_hash_unique
    ON audit_events (hash)
    WHERE hash IS NOT NULL;

COMMENT ON COLUMN audit_events.prev_hash IS
    'Hash of the previous audit event; empty for the first event.';
COMMENT ON COLUMN audit_events.hash IS
    'SHA-256 over the canonical event fields and prev_hash.';
COMMENT ON TABLE audit_chain_head IS
    'Singleton head used to serialize appends and detect truncation.';
