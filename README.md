# NeoDNS

- **Versión:** 0.5.1
- **Novedades:** [CHANGELOG de la 0.5.1](CHANGELOG.md#051---2026-12-17) · [historial completo](CHANGELOG.md)
- **Estado:** publica zonas en BIND 9 mediante snapshot y agente, con estado aplicado, drift, historial, heartbeat, configuración del motor, plano de control y auditoría verificable
- **Aplicación NeoID:** `neodns` en la organización `homelab`
- **Licencia:** Apache-2.0

NeoDNS gestiona zonas y registros DNS del homelab. Delega identidad, autenticación y permisos en NeoID mediante OpenID Connect y no almacena contraseñas ni sesiones de identidad propias.

## Despliegue LAN

Los valores concretos de host, IP, certificados y rutas son de tu entorno y no
se versionan. El repositorio incluye plantillas:

- `deploy/neodns.lan.toml.example`: configuración de NeoDNS.
- `deploy/compose.lan.yaml.example` y `deploy/Caddyfile.lan.example`: despliegue.
- `deploy/bind-test/agent.toml.example`: configuración del agente BIND.

Sustituye los placeholders (`neodns.example`, `192.0.2.53`, `/ruta/a/...`) por
tu host, IP y certificados reales. El acceso por IP requiere que el certificado
incluya el SAN correspondiente. El despliegue vive en `deploy/compose.lan.yaml`
con PostgreSQL propio, Caddy y la consola compilada.

NeoDNS publica zonas en BIND 9 mediante un snapshot versionado y un agente que escribe los ficheros, valida, recarga y verifica el serial cargado. NeoDNS sigue siendo el plano de control: el motor DNS es un adaptador, y PowerDNS o un servidor propio pueden añadirse sin cambiar el modelo ni la API.

## Qué incluye la 0.4

- Login OIDC Authorization Code + PKCE contra NeoID con Neosdk `neoid` + `session` (`0.3.0`): `state`, `nonce`, validación del ID token, sesiones opacas, CSRF y cifrado de tokens en servidor.
- Tokens de acceso y refresco cifrados con AES-256-GCM en la base de datos; el navegador solo recibe una cookie de sesión HttpOnly.
- Renovación silenciosa con rotación del refresh token y actualización de permisos desde UserInfo.
- Aislamiento multi-organización: la organización sale siempre de la sesión, nunca del cuerpo ni de la URL. Las decisiones de aislamiento usan `organization_id`, no el slug.
- Organización de control independiente de la organización OIDC: restringir el login y administrar la instalación son responsabilidades distintas.
- Permisos `neodns.zone.*`, `neodns.record.*`, `neodns.settings.*`, `neodns.services.*`, `neodns.publication.*` y `neodns.admin` aplicados en backend.
- CRUD de zonas y de registros A, AAAA, CAA, CNAME, DS, MX, NS, PTR, SRV, SSHFP, TLSA y TXT con validación DNS. El catálogo se define en código y se expone por API; la base de datos solo permite ocultar u ordenar tipos.
- Auditoría append-only de cambios y de login/logout.
- OpenAPI generado desde el código.
- Consola React 19 + TypeScript + `@neoui/react` 0.2.0, con catálogos ES/EN.
  La cabecera usa `Brand` y `AccountMenu`; el tema se exporta con
  `@neoui/tokens/theme-export`.
- Contrato de snapshot DNS independiente del motor (`GET /v1/dns/snapshot`) y
  publicador de ficheros normalizados; BIND/PowerDNS se conectan como adaptadores.
- Vista **Servicios** con estado del snapshot, publicación por zona, drift,
  heartbeat y reintento, además de la configuración del motor (forwarders,
  recursión, DNSSEC, escucha y transferencia).
- Plano de control: preview con diff y validación en el agente, estado real del
  motor, freeze/resume, comandos de rollback/reload/notify y historial de
  registros con restauración.
- Consola del plano de control: estado del motor, freeze/resume, comandos,
  preview con diff, validación en el agente e historial con restauración.
- Agente BIND con HTTPS obligatorio, reportes con reintento y timeout en
  `rndc`, `named-checkzone` y `named-checkconf`.
- Publicación transaccional: releases versionados, validación completa antes de
  activar, un único symlink `current` como conmutador atómico, bloqueo entre
  agentes y rollback determinista.
- Runbook de producción en `docs/production-bind.md`.

### Publicación DNS

NeoDNS no habla DNS. Expone un snapshot versionado para que cualquier motor lo
consuma:

```http
GET /v1/dns/snapshot
Authorization: Bearer <NEO_DNS_SNAPSHOT_TOKEN>
```

```bash
curl -H "Authorization: Bearer $NEO_DNS_SNAPSHOT_TOKEN" \
  https://neodns.example:8444/v1/dns/snapshot
```

El `version` es un hash del contenido y se envía como `ETag`; con
`If-None-Match` el servidor responde `304`. Cada zona incluye además un
`soa_serial` persistente que solo avanza con los cambios, para que los
secundarios detecten las actualizaciones. El endpoint es de servicio, no de
usuario: no usa sesión ni cookies. Si no hay token configurado, responde `503`.

`neodns-dns` contiene el puerto `DnsPublisher`, un publicador de ficheros
normalizados y un publicador falso para tests. BIND, PowerDNS o un servidor
propio se añaden como adaptadores sin tocar el modelo ni la API.

El agente BIND de pruebas vive en `deploy/bind-test/`: levanta BIND 9 aislado en
`192.0.2.53:5354`, consume el snapshot y publica `test.example`.

```toml
[dns]
snapshot_token_file = "deploy/secrets/snapshot_token"
```

### Organización OIDC y organización de control

`oidc.organization` (y `oidc.organization_id` en producción) limitan qué
organización puede iniciar sesión. `control.organization_id` decide qué
organización puede leer o cambiar los ajustes globales del motor y reintentar
publicaciones. Son claves independientes:

- Permitir el login de varias organizaciones no concede administración global.
- Sin `control.organization_id`, las operaciones globales fallan con `403`.
- Un slug sin UUID en `[control]` es un error de configuración; el slug nunca
  autoriza por sí solo.

### Publicación transaccional

Cada snapshot se escribe en `releases/<versión>-<uuid>/`, se valida completo con
`named-checkzone` y `named-checkconf` y solo entonces se conmuta el symlink
`current` con un `rename(2)` atómico. BIND incluye un único `current.conf`; la
versión anterior se conserva hasta confirmar la nueva, y un fallo de activación,
`rndc reconfig`, recarga o verificación restaura la anterior. El agente toma un
bloqueo exclusivo, recupera punteros tras un reinicio y descarta candidatos
abandonados.

## Requisitos

- Rust 1.90 (fijado en `rust-toolchain.toml`).
- PostgreSQL 17.
- Node 24 y pnpm 11.25.0 para la consola.
- Una instancia de NeoID con un cliente OAuth registrado. Ver [registro en NeoID](docs/neoid-registration.md).

## Puesta en marcha

```bash
cp neodns.toml.example neodns.toml
mkdir -p deploy/secrets && chmod 700 deploy/secrets
cargo run -q -p neodns-server -- keygen > deploy/secrets/session_key
printf '%s\n' '<secreto-del-cliente-neodns>' > deploy/secrets/oidc_client_secret
chmod 600 deploy/secrets/*
cargo run -p neodns-server -- migrate
cargo run -p neodns-server -- serve
```

En otra terminal:

```bash
git submodule update --init --recursive
npx pnpm@11.25.0 --dir web install --frozen-lockfile
npx pnpm@11.25.0 --dir web dev
```

`neodns.toml` y `.env` están ignorados. No commitees claves ni secretos.

## Configuración

`neodns.toml` se carga desde `NEO_DNS_CONFIG` o `./neodns.toml`. Cualquier secreto admite un `_FILE` equivalente para Docker secrets:

| Variable | Efecto |
|---|---|
| `NEO_DNS_CONFIG` | Ruta del TOML |
| `NEO_DNS_BIND` | Dirección del listener |
| `NEO_DNS_PUBLIC_URL` | URL pública de la consola |
| `NEO_DNS_COOKIE_SECURE` | `true`/`false` |
| `NEO_DNS_DATABASE_URL` o `_FILE` | Conexión PostgreSQL |
| `NEO_DNS_OIDC_CLIENT_SECRET` o `_FILE` | Secreto del cliente |
| `NEO_DNS_OIDC_ORGANIZATION` | Slug enviado a NeoID al iniciar sesión |
| `NEO_DNS_OIDC_ORGANIZATION_ID` | UUID estable que restringe el login |
| `NEO_DNS_CONTROL_ORGANIZATION` | Slug legible de la organización de control |
| `NEO_DNS_CONTROL_ORGANIZATION_ID` | UUID que autoriza operaciones globales |
| `NEO_DNS_SESSION_KEY` o `_FILE` | Clave de 32 bytes en base64 |
| `NEO_DNS_ENV=production` | Exige HTTPS, cookies seguras, cliente confidencial y organización de control con ID |
| `RUST_LOG` | Filtro de `tracing` |

## Comandos

```bash
cargo run -p neodns-server -- serve      # API
cargo run -p neodns-server -- migrate    # migraciones forward-only
cargo run -p neodns-server -- cleanup    # sesiones y logins caducados
cargo run -p neodns-server -- keygen     # clave de sesión base64
cargo run -p neodns-server -- openapi    # contrato OpenAPI
```

## Verificación

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo run -q -p neodns-server -- openapi > docs/openapi.json
npx pnpm@11.25.0 --dir web test
npx pnpm@11.25.0 --dir web build
```

Los tests de integración necesitan PostgreSQL:

```bash
TEST_DATABASE_URL=postgres://neodns:neodns@localhost:5432/neodns \
  cargo test -p neodns-api -p neodns-auth -- --ignored
```

## Estructura

```text
crates/neodns-core    Dominio, validación DNS, persistencia y auditoría
crates/neodns-auth    OIDC contra NeoID y sesiones de servidor
crates/neodns-api     Rutas axum, extractores, permisos y OpenAPI
crates/neodns-server  Configuración, CLI y composición
migrations/           SQL forward-only embebido en el binario
web/                  Consola React + NeoUI
docs/                 Arquitectura, seguridad, operación y registro NeoID
```

## Documentación

- [Arquitectura](docs/architecture.md)
- [Seguridad](docs/security.md)
- [Operación](docs/operations.md)
- [Registro en NeoID](docs/neoid-registration.md)
- [Roadmap](docs/roadmap.md)

## Licencia

Apache-2.0. Ver [LICENSE](LICENSE).
