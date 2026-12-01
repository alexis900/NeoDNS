-- Record type catalogue and per-deployment overrides.
--
-- The supported types and their validation live in neodns-core. This table only
-- stores deployment overrides for visibility and order; a code that is not
-- implemented in the application is ignored.
CREATE TABLE record_type_settings (
    code text PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true,
    sort_order integer,
    updated_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO record_type_settings (code, enabled, sort_order)
VALUES
    ('A', true, 10),
    ('AAAA', true, 20),
    ('CAA', true, 30),
    ('CNAME', true, 40),
    ('DS', true, 50),
    ('MX', true, 60),
    ('NS', true, 70),
    ('PTR', true, 80),
    ('SRV', true, 90),
    ('SSHFP', true, 100),
    ('TLSA', true, 110),
    ('TXT', true, 120);

ALTER TABLE records DROP CONSTRAINT records_type_known;
ALTER TABLE records ADD CONSTRAINT records_type_known CHECK (
    type IN ('A', 'AAAA', 'CAA', 'CNAME', 'DS', 'MX', 'NS', 'PTR', 'SRV', 'SSHFP', 'TLSA', 'TXT')
);
