-- Zones can be disabled without deleting their records.
-- Forward-only.

ALTER TABLE zones
    ADD COLUMN enabled boolean NOT NULL DEFAULT true;

COMMENT ON COLUMN zones.enabled IS
    'Disabled zones are kept in the database but excluded from every snapshot.';
