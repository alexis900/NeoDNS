# Changelog

Todas las versiones notables se documentan aquí. El formato sigue
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa
[versionado semántico](https://semver.org/lang/es/).

## [Unreleased]

## [0.2.1] - 2026-12-01

### Security

- TXT: se rechazan CR, LF, CRLF, tabuladores, NUL, DEL y demás caracteres de
  control; el adaptador escapa comillas, barras y bytes no imprimibles y divide
  en cadenas de 255 bytes.
- El agente exige HTTPS por defecto y rechaza credenciales en la URL. HTTP solo
  con `allow_insecure_http = true` para desarrollo.
- El hash del snapshot usa longitud por campo y recuentos, sin ambigüedades por
  concatenación.

### Fixed

- Una colisión exacta o por solapamiento ancestro/descendiente de nombres de
  zona entre organizaciones falla la publicación antes de escribir ficheros.
- La configuración global del motor y el reintento están reservados a la
  organización de control; Servicios filtra zonas y publicaciones por la
  organización de la sesión.
- El agente en modo `once` devuelve error si la sincronización falla, y el serial
  SOA no hace *panic* con versiones no ASCII.
- Los reportes de publicación se reintentan con backoff acotado y el agente no
  confirma el ETag hasta que el servidor los acepta.
- `rndc`, `named-checkzone` y `named-checkconf` tienen timeout y `kill_on_drop`.
- El AAL y los métodos de autenticación de UserInfo prevalecen sobre el ID token.
- El mapa de locks de renovación poda entradas sin esperas activas.
- El submódulo NeoUI apunta a un commit accesible y el job de base de datos pasa
  en una base vacía.

## [0.2.0] - 2026-12-01

### Added

- Contrato de snapshot DNS independiente del motor (`GET /v1/dns/snapshot`) con
  token de servicio, `ETag`/304 y versionado por hash de contenido.
- Crate `neodns-dns` con el puerto `DnsPublisher`, `EngineCapabilities`,
  `FilePublisher` de zonas normalizadas y `FakePublisher` para tests.
- Agente `neodns-bind-agent` y BIND 9 de pruebas en `192.0.2.53:5354`:
  snapshot -> ficheros de zona -> `rndc reconfig`.
- Endurecimiento del agente: `named-checkzone` antes de recargar, verificación
  del serial con `rndc zonestatus` y ejecución como UID `65532`.
- Heartbeat del agente, estado `stale`, estado por zona, historial de publicación
  y botón **Reintentar publicación**.
- Configuración del motor publicada en el snapshot: forwarders, recursión,
  validación DNSSEC, direcciones de escucha y ACL de transferencia. El agente
  escribe y valida `options.conf` con `named-checkconf`.
- Permisos `neodns.services.read`, `neodns.publication.read` y
  `neodns.publication.retry`; la pestaña Servicios y sus tarjetas se muestran
  según permisos.
- Runbook de producción BIND en `docs/production-bind.md`.
- Vista **Servicios** en la consola con estado del snapshot, endpoint y BIND de
  pruebas, y actualización bajo demanda.
- Publicación por zona en `dns_publications`, reporte del agente en
  `POST /v1/dns/publications` y estado de drift en Servicios.
- `dns.snapshot_token`/`snapshot_token_file` y su secreto en Compose.

## [0.1.0] - 2026-11-30

### Added

- Login OpenID Connect Authorization Code + PKCE contra NeoID, con `state`,
  `nonce`, validación del ID token y organización fijada por configuración.
- Sesiones opacas en servidor con cookie `HttpOnly`, doble envío CSRF y tokens
  de acceso/refresco cifrados con AES-256-GCM.
- Renovación de sesión con rotación del refresh token y actualización de
  permisos y organización desde UserInfo.
- CRUD de zonas y registros A, AAAA, CNAME, MX, NS, SRV y TXT con validación
  DNS y reglas de exclusividad de CNAME.
- Aislamiento multi-organización derivado de la sesión y tests cross-tenant.
- Catálogo de permisos `neodns.zone.read/write`, `neodns.record.read/write`,
  `neodns.settings.read/write` y `neodns.admin`, con matriz de roles
  `neodns-viewer`, `neodns-editor` y `neodns-admin`.
- Auditoría append-only de login, logout, cambios de zona y cambios de
  registro, protegida por trigger contra `UPDATE` y `DELETE`.
- API OpenAPI 3.1 generada desde el código.
- Consola React 19 + TypeScript + NeoUI con catálogos ES/EN, gestión de zonas y
  registros, estados vacíos y de error.
- Comandos `serve`, `migrate`, `cleanup`, `keygen` y `openapi`.
- Despliegue con Docker Compose, PostgreSQL 17, Caddy y secretos por archivo.
- Despliegue LAN con acceso por IP (`https://192.0.2.53:8444`) y por nombre
  (por ejemplo `https://neodns.example:8444`), certificado con SAN IP y cliente público
  con PKCE registrado en NeoID.
- Documentación de arquitectura, seguridad, operación, registro en NeoID y
  roadmap.

### Security

- La organización nunca se acepta desde el cuerpo, la query o el path.
- Los permisos se aplican en backend en cada handler; la consola solo oculta
  acciones.
- Las cookies de sesión y login usan `SameSite=Lax`, `Path=/` y `Secure` en
  producción.
- La configuración de producción exige HTTPS, cookies seguras y cliente
  confidencial.

### Known limitations

- No hay motor DNS: la 0.1 no responde consultas ni publica zonas.
- La cadena de integridad SHA-256 de la auditoría llega en 0.2; el log ya es
  append-only.
- No hay paginación, importación/exportación de zonas ni métricas Prometheus.
- La sesión se revalida contra NeoID al renovar el token; no en cada petición.
- La renovación se serializa en memoria: la 0.1 asume una sola instancia.
