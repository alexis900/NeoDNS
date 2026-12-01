# BIND 9 test target

This compose file runs an isolated BIND 9 authoritative server and the NeoDNS
agent. It does not touch `ns1` or port 53.

- DNS: `192.0.2.53:5354` (UDP/TCP). Port 5353 is already used by mDNS on the host.
- Test zone: `test.example`.
- Agent: pulls `/v1/dns/snapshot`, writes `zones/` and `options.conf`, validates
  with `named-checkzone` and `named-checkconf`, calls `rndc reconfig` +
  `rndc reload`, verifies the loaded serial with `rndc zonestatus` and reports
  the result.
- Forwarders, recursion and DNSSEC validation come from **Servicios →
  Configuración del motor DNS**; `named.conf` includes `/zones/options.conf`.
- The agent runs as UID `65532`; the zones volume is prepared by `zones-init`.

## Start

```bash
cd deploy/bind-test
# The token is shared with the main NeoDNS deployment.
test -s ../secrets/snapshot_token || openssl rand -base64 32 > ../secrets/snapshot_token
chmod 644 ../secrets/snapshot_token   # el directorio secrets/ es 0700
mkdir -p secrets
if [ ! -s secrets/rndc.key ]; then
  secret=$(openssl rand -base64 32 | tr -d '\n')
  printf 'key "rndc-key" {\n  algorithm hmac-sha256;\n  secret "%s";\n};\n' "$secret" > secrets/rndc.key
fi
chmod 644 secrets/rndc.key   # el directorio secrets/ es 0700
cp agent.toml.example agent.toml   # adapt url and paths
printf 'NEO_DNS_BIND_ADDRESS=192.0.2.53\nNEO_DNS_CA_CERT=/ruta/a/tu-ca.crt\n' > .env
docker compose up -d --build
```

## Verify

```bash
docker compose ps
docker logs --tail 20 neodns-bind-test-agent-1
dig @192.0.2.53 -p 5354 test.example SOA +short
dig @192.0.2.53 -p 5354 www.test.example A +short
```

The zone must include an A/AAAA record for the NS target (`ns1`), otherwise BIND
refuses to load it.

## Stop

```bash
docker compose down
```

Generated zone files are ignored; `secrets/rndc.key` is ignored too.
