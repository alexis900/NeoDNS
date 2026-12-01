-- Engine settings that NeoDNS publishes with the snapshot.

CREATE TABLE dns_settings (
    engine text PRIMARY KEY CHECK (engine ~ '^[a-z][a-z0-9_-]{0,31}$'),
    forwarders text[] NOT NULL DEFAULT '{}' CHECK (cardinality(forwarders) <= 10),
    recursion boolean NOT NULL DEFAULT false,
    dnssec_validation boolean NOT NULL DEFAULT true,
    listen_addresses text[] NOT NULL DEFAULT '{}' CHECK (cardinality(listen_addresses) <= 10),
    allow_transfer text[] NOT NULL DEFAULT '{}' CHECK (cardinality(allow_transfer) <= 20),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
