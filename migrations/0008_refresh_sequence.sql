-- Monotonic request sequence for refresh consumption. The old timestamp
-- comparison could consume a newer concurrent request or depend on distinct
-- timestamps; the sequence is compared as an integer.
ALTER TABLE dns_agents ADD COLUMN refresh_request_seq bigint NOT NULL DEFAULT 0;
ALTER TABLE dns_agents ADD COLUMN refresh_consumed_seq bigint NOT NULL DEFAULT 0;

UPDATE dns_agents
   SET refresh_request_seq = 1,
       refresh_consumed_seq = 0
 WHERE refresh_requested_at IS NOT NULL;

ALTER TABLE dns_agents ADD CONSTRAINT dns_agents_refresh_seq_order
    CHECK (refresh_consumed_seq <= refresh_request_seq);
