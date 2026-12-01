-- Separate the version being attempted from the version currently served, and
-- make publication history idempotent for repeated reports.
ALTER TABLE dns_publications ADD COLUMN serving_version text;

UPDATE dns_publications
   SET serving_version = version
 WHERE state = 'applied';

ALTER TABLE dns_publications ADD CONSTRAINT dns_publications_serving_version_len
    CHECK (serving_version IS NULL OR length(serving_version) BETWEEN 1 AND 128);

-- Keep the oldest event for each (engine, zone, version, state) before adding
-- the uniqueness constraint that makes retries harmless.
DELETE FROM dns_publication_events duplicate
 USING dns_publication_events original
 WHERE duplicate.engine = original.engine
   AND duplicate.zone_id = original.zone_id
   AND duplicate.version = original.version
   AND duplicate.state = original.state
   AND duplicate.id > original.id;

CREATE UNIQUE INDEX dns_publication_events_idempotency
    ON dns_publication_events (engine, zone_id, version, state);
