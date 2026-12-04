# NeoDNS — Guía del repositorio

NeoDNS gestiona zonas y registros DNS del homelab y delega identidad y permisos en NeoID. La arquitectura documentada es el contrato; si el código la cambia, actualiza el documento o añade un ADR.

## Estado

**0.5.0.** CRUD de zonas y registros, login OIDC, sesiones de servidor, permisos `neodns.*`, auditoría append-only, OpenAPI y consola. Incluye snapshot versionado, agente BIND 9 con `named-checkzone`/`named-checkconf`, publicación por zona, drift, historial, heartbeat, reintento y configuración del motor. Añade el plano de control DNS: preview y validación por el agente, estado real del motor, freeze/resume, comandos, zonas desactivables, historial de registros con restauración, paginación, consola del plano de control y cadena SHA-256 de auditoría con `audit verify`. PowerDNS queda para una versión posterior.

## Reglas permanentes

1. **Issue primero.** No se implementa nada sin una issue con objetivo y criterios de aceptación verificables.
2. **Rama por tarea.** `feat/`, `fix/`, `refactor/`, `docs/`, `audit/`. No se trabaja sobre `main`.
3. **Criterios de aceptación = Definition of Done.** Si algo queda pendiente, la issue no se cierra.
4. **Aislamiento multi-organización.** Toda operación usa el `organization_id` de la sesión. Nunca se acepta del cuerpo, query o path. Toda consulta nueva necesita un test cross-tenant.
5. **Autorización en backend.** La UI puede ocultar, pero nunca decide. Cada endpoint declara el permiso que exige y tiene test de denegación.
6. **Criptografía estándar.** Argon2id no aplica: NeoDNS no guarda contraseñas. OIDC, JOSE y AES-256-GCM se usan a través de librerías mantenidas. No se escriben primitivas.
7. **Fronteras de módulos.** `neodns-core` no depende de `neodns-auth`, `neodns-api`, `neodns-dns` ni `neodns-server`. `neodns-auth` no depende de `neodns-api`. `neodns-dns` solo depende de `neodns-core` y contiene el puerto de publicación y adaptadores; ningún adaptador de motor entra en `neodns-core`. `neodns-bind-agent` es un binario de despliegue y no se importa desde el dominio. Cada crate posee sus tablas: `neodns-core` es dueño de `zones`, `records` y `audit_events`; `neodns-auth` de `auth_sessions` y `login_requests`.
8. **NeoUI no se duplica.** La consola compone `@neoui/react`. No se declaran primitivas propias (`Button`, `Table`, `Dialog`, `Toast`, formularios).
9. **i18n.** Todo texto visible pasa por `t(...)`. Los catálogos son `web/src/locales/es.ts` y `web/src/locales/en.ts`; las claves fuente están en español.
10. **Migraciones forward-only.** Numeradas e inmutables una vez publicadas. Un cambio destructivo usa expand/contract en releases distintas.
11. **Versionado semántico.** `0.0.x` interno, `0.x.0` funcional, `1.0.0` estable.
12. **Documentación viva.** Todo cambio de API, modelo, seguridad o despliegue actualiza su documento y el `CHANGELOG.md` en `[Unreleased]`.
13. **Secretos fuera del repositorio.** Nunca se commitean claves, tokens, secretos de cliente ni `.env` reales. Los logs no contienen tokens, secretos ni PII innecesaria.
14. **Idioma.** Documentación y producto en español. Identificadores, tablas, columnas y código en inglés.

## Verificación

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo run -q -p neodns-server -- openapi > docs/openapi.json
npx pnpm@11.25.0 --dir web test
npx pnpm@11.25.0 --dir web build
```

Tests de base de datos:

```bash
TEST_DATABASE_URL=postgres://neodns:neodns@localhost:5432/neodns \
  cargo test -p neodns-api -p neodns-auth -- --ignored --test-threads=1
```

- `sqlx::migrate!` embebe las migraciones en el binario: tras añadir o editar una migración, recompila.
- El servidor no migra al arrancar. `serve` comprueba la versión aplicada y falla si está desactualizada.
- Si cambias rutas o DTOs, regenera `docs/openapi.json`; no lo edites a mano.

## Base de datos y ejecución

```bash
cp neodns.toml.example neodns.toml
cargo run -p neodns-server -- keygen
cargo run -p neodns-server -- migrate
cargo run -p neodns-server -- serve
```

- Cada `NEO_DNS_*` sensible admite `_FILE`.
- `cleanup` purga `login_requests` caducados y sesiones caducadas o revocadas con más de 7 días. No purga auditoría.
- En producción la configuración exige HTTPS, `cookie_secure = true`, cliente confidencial y `oidc.organization`.

## Consola

```bash
git submodule update --init --recursive
npx pnpm@11.25.0 --dir web install --frozen-lockfile
npx pnpm@11.25.0 --dir web test
npx pnpm@11.25.0 --dir web build
```

- `web/vendor/neoui` es un submódulo (0.2.0). Se importa por alias de Vite/TypeScript, no como dependencia npm.
- `pnpm --dir web test` usa `node --test`, `jsdom` y axe.

## Seguridad

- Contrato: [docs/security.md](docs/security.md).
- La sesión es una cookie HttpOnly `neodns_session`; el CSRF es doble envío con `neodns_csrf` y `X-CSRF-Token`.
- Los tokens viven cifrados en `auth_sessions`; la clave es `sessions.key`/`NEO_DNS_SESSION_KEY`.
- Una ruta nueva que resuelva sesión debe usar el extractor `CurrentSession` y llamar a `principal.require(Permission::…)`.
- La auditoría es append-only por trigger; no añadas código que actualice o borre `audit_events`.
- Para una vulnerabilidad explotable no abras una issue pública: sigue [SECURITY.md](SECURITY.md).

## Commits y PRs

- Remoto `github.com/alexis900/NeoDNS`; autenticación con `gh` por HTTPS.
- [Conventional Commits](https://www.conventionalcommits.org/es/v1.0.0/): tipo, scope opcional y descripción en minúscula, sin punto final.
- Tipos: `feat`, `fix`, `refactor`, `perf`, `test`, `docs`, `build`, `ci`, `chore`, `security`, `revert`.
- Ámbitos: `core`, `auth`, `api`, `server`, `web`, `neoui`, `deploy`, `docs`, `db`.
- `Refs #N`; `Closes #N` solo si se cumplen todos los criterios.
- Un commit, un cambio coherente. No mezcles refactors con features ni formato con lógica.
- No se abre PR hasta que el usuario lo pida o la tarea esté lista para revisión.
