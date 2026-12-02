# BIND 9 test target

This compose file runs an isolated BIND 9 authoritative server and the NeoDNS
agent. It does not touch `ns1` or port 53.

- DNS: `192.0.2.53:5354` (UDP/TCP). Port 5353 is already used by mDNS on the host.
- Test zone: `test.example`.
- Agent: pulls `/v1/dns/snapshot`, writes a complete candidate under
  `releases/`, validates every zone with `named-checkzone` and the generated
  `named.conf` with `named-checkconf`, then switches the `current` symlink,
  calls `rndc reconfig` + `rndc reload`, verifies the loaded serial with
  `rndc zonestatus` and reports the result. A failed publication rolls back.
- Forwarders, recursion and DNSSEC validation come from **Servicios →
  Configuración del motor DNS**; `named.conf` only includes
  `/zones/current.conf`.
- The agent runs as UID `65532`; the zones volume is prepared by `zones-init`.
  Releases and `current` must stay on the same filesystem.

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
if [ ! -s secrets/manifest.key ]; then
  cargo run -q -p neodns-bind-agent -- keygen \
    --private secrets/manifest.key --public secrets/manifest.pub
fi
# The agent runs as UID 65532 and requires a private key it owns.
docker run --rm -v "$PWD/secrets:/s" alpine sh -c \
  'chown 65532:65532 /s/manifest.key && chmod 600 /s/manifest.key && chmod 644 /s/manifest.pub'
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

Generated releases, `current`, `current.conf` and the lock file are ignored;
`secrets/rndc.key` is ignored too. To inspect the active release:

```bash
readlink -f deploy/bind-test/zones/current
```
