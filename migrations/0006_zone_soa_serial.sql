-- Persistent, monotonic SOA serial per zone.
--
-- The previous serial was derived from the snapshot hash and could move
-- backwards. Existing zones are initialized to the current Unix time truncated
-- to 32 bits; subsequent changes increment the counter modulo 2^32.
ALTER TABLE zones ADD COLUMN soa_serial bigint NOT NULL DEFAULT 0;

UPDATE zones
   SET soa_serial = (EXTRACT(EPOCH FROM now())::bigint % 4294967296);

ALTER TABLE zones ADD CONSTRAINT zones_soa_serial_range
    CHECK (soa_serial BETWEEN 0 AND 4294967295);
