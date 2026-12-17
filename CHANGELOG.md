# Changelog

Todas las versiones notables se documentan aquí. El formato sigue
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa
[versionado semántico](https://semver.org/lang/es/).

## [Unreleased]

## [0.5.1] - 2026-12-17

### Changed

- Dependencia `neosdk` actualizada a `v0.3.1` (correcciones de auditoría de seguridad), con
  `offline_access` derivado de los scopes configurados; arnés `neoserver-validation` al mismo tag.
- `neodns-auth` consume NeoSDK (`neosdk::neoid` y `neosdk::session`):
  discovery, autorización, canje, refresh/rotación, JWKS, UserInfo, revocación y logout; tokens
  opacos y hash SHA-256, verificación CSRF y cifrado `TokenCipher`. Se eliminan `openidconnect` y
  el AES-GCM propio de `neodns-auth`; la API pública de `neodns-auth` se mantiene.
- La sesión conserva su tabla, políticas y nombres de cookie configurables (`neodns_session`/
  `neodns_csrf`) como diferencia documentada frente a NeoHub.

### Security

- Las sesiones cifradas con el formato local anterior a `TokenCipher` se tratan como no
  autenticadas tras la actualización y requieren un nuevo login.

### Added

- Arnés `tools/neoserver-validation` que valida NeoDNS como consumidor del cliente
  `neosdk-neoserver` v1 con el tipo real `neodns_core::Zone` (capabilities, bearer delegado,
  cursor, ETag/If-Match, idempotencia y `problem+json`).
- Configuración del motor: `allow_query`, `listen_on_v6` y `port` viajan en el
  snapshot y se editan desde la consola. La migración `0017` añade las columnas
  con valores seguros; `agent.toml` queda como fallback para snapshots
  anteriores a 0.6 y el agente avisa una vez.
- Historial de configuración BIND con `dns_settings_revisions`: cada guardado
  crea una revisión inmutable con hash SHA-256, diff y restauración. La
  restauración crea una revisión nueva y queda auditada. Nuevos endpoints
  `GET /v1/settings/dns/revisions`, `GET .../{id}` y
  `POST .../{id}/restore`.
- Modelo `BindOptions` por secciones estables (`options`, `security`,
  `logging`, `statistics`, `dnssec`, `views`) con rechazo de claves
  desconocidas, y capacidades del agente por heartbeat: versión del motor,
  esquema y secciones soportadas. Nuevo endpoint
  `GET /v1/settings/dns/capabilities`; la consola muestra las capacidades y
  desactiva el formulario si el agente es incompatible.
- SOA, NS por zona y avisos de glue: columnas opcionales en `zones`, render
  por zona con herencia de los valores de instalación, avisos no bloqueantes en
  `GET /v1/zones/{id}/warnings` y en el preview, e historial inmutable
  `zone_config_revisions` con diff y restauración auditada (`GET
  /v1/zones/{id}/config-history` y `POST .../{revision_id}/restore`). La consola
  añade el editor SOA/NS, los avisos y la tarjeta de historial de configuración
  de zona.
- Arnés de CI con BIND real: ejemplo `bind_fixture`, job `bind` con
  `named-checkconf`, `named-checkzone`, arranque de `named` y consulta `dig` en
  BIND 9.18 y 9.20, corpus determinista de validación hostil y prueba de
  actualización desde 0.5.0 (`upgrade.rs`). Matriz en
  `docs/bind-compatibility.md`; 9.22 queda sin verificar por no haber
  paquete/imagen estable disponible.

## [0.5.0] - 2026-12-04

### Added

- Consola del plano de control: estado real del motor, freeze/resume,
  historial de comandos, reload/notify por zona, rollback, preview de
  `named.conf` con diff y validación en el agente, e historial de registros con
  restauración.
- Cadena SHA-256 en `audit_events` con cabecera de cadena, backfill inicial y
  comando `neodns-server audit verify`.
- Uptime del motor calculado desde `boot time` cuando `rndc status` no imprime
  `uptime:`.

### Fixed

- El aviso de zona desactivada solo aparece con `enabled === false`; ya no se
  muestra si una API anterior no envía el campo.
- Editar y reactivar una zona depende de `neodns.zone.write`, no de
  `neodns.record.write`, y el aviso incluye un botón directo de reactivación.

## [0.4.0] - 2026-12-03

### Security

- Rate limiting por IP en login, callback y resto de `/v1/`: ventana fija de
  60 s, `429` con `Retry-After`, `/healthz` excluido y soporte opcional de
  `X-Forwarded-For` detrás de un proxy.
- Revalidación de sesión con UserInfo cada `sessions.revalidate_seconds` (30 s
  por defecto): actualiza permisos, `aal`, `amr`, nombre y correo, y revoca la
  sesión local si NeoID responde `401`/`403`. Un fallo transitorio del proveedor
  se reintenta en el siguiente intervalo sin revocar la sesión.
- Producción exige `rate_limit.enabled = true` y
  `sessions.revalidate_seconds > 0`.
- Nuevos controles del motor con permiso propio `neodns.publication.control`,
  organización de control obligatoria y auditoría: freeze/resume, rollback,
  reload y notify. El preview exige la organización de control y no escribe.

### Added

- Migración `0010_session_revalidation.sql` con `auth_sessions.revalidated_at`.
- Preview de publicación (`POST /v1/dns/preview`) con render de `named.conf` y
  zonas, validación de ajustes y diff sin persistir.
- Estado real del motor (`GET /v1/dns/engine/status`) con versión, uptime,
  último reload, salida de `rndc status` y serial servido frente al deseado.
- Freeze/resume de publicación; con el motor congelado el snapshot responde
  `423`.
- Cola de comandos `rollback`/`reload`/`notify`/`validate` entregada por
  heartbeat y reportada con el token de servicio. `reload` admite una zona.
- Validación del preview con `named-checkzone`/`named-checkconf` en el agente,
  en un directorio temporal, con consulta asíncrona del resultado.
- Zonas desactivables sin borrar registros: se excluyen de los snapshots.
- Historial inmutable de registros con diff y restauración, y paginación
  (`limit`/`offset`) con búsqueda en zonas, registros y auditoría.
- Migraciones `0011_engine_status.sql`, `0012_zone_enabled.sql`,
  `0013_agent_commands.sql`, `0014_record_revisions.sql` y
  `0015_validate_command.sql`.

## [0.3.0] - 2026-12-02

### Changed

- Refactorización interna sin cambios funcionales: `neodns-dns` dividido en
  módulos de manifiesto, marcadores, releases, recuperación, migración, AXFR y
  renderizado; el agente en config/keys/CLI/HTTP/BIND/validación/verificación/
  reporte/publicación/recuperación; la API en DTOs y tests por dominio; core/auth
  en submódulos de DNS, snapshot y OIDC; y el frontend con hooks y componentes
  extraídos de `Workspace`.

## [0.2.15] - 2026-12-02

### Security

- `read_snapshot` exige que la fuente de rollback esté dentro de `releases/`,
  sea un directorio real sin symlink, tenga integridad firmada y marcadores
  `verified` y `confirmed` válidos. Una release solo firmada no puede ser origen
  de rollback.

## [0.2.14] - 2026-12-02

### Security

- El estado confirmado se deriva del `current` real y exige manifiesto, firma,
  hashes, secuencia, marcadores `verified`/`confirmed` y coherencia con el ancla.
- El agente aborta el arranque si no puede garantizar la integridad del estado;
  una instalación vacía sigue siendo bootstrap.
- `rollback-to` publica una snapshot guardada mediante el flujo normal:
  checkzone, checkconf, activación, reconfig, reload, verificación y confirmación.
- Las releases nuevas guardan `snapshot.json` para permitir rollback verificado.
- La recuperación repara un ancla retrasada tras una confirmación interrumpida.

## [0.2.13] - 2026-12-02

### Security

- El suelo monotónico del heartbeat se actualiza en una transacción con bloqueo
  de fila: secuencia y release siempre pertenecen al mismo estado.
- El agente distingue bootstrap de corrupción al leer el estado confirmado y
  propaga los errores en lugar de enviar un heartbeat vacío.
- `rollback-to` crea una release nueva con secuencia nueva y auditoría
  `rollback_from`; no modifica ni reutiliza la release histórica.
- El test de escritor concurrente es determinista y verifica explícitamente
  éxito/fallo, manifiesto, ficheros y symlinks.
- Perfil AppArmor sin `deny /** w` que anulaba los permisos de escritura.

## [0.2.12] - 2026-12-02

### Security

- `write_marker` liga la firma a los bytes exactos del manifiesto y reverifica
  firma, versión e integridad antes y después de escribir el marcador.
- El almacén exige propietario correcto y directorios sin escritura de
  grupo/mundo.
- Tests de TOCTOU determinista y de escritor concurrente que ignora el lock.

## [0.2.11] - 2026-12-02

### Security

- El heartbeat envía la release y secuencia confirmadas. NeoDNS mantiene un
  suelo monotónico por motor y responde `restore_detected` si el agente presenta
  un estado anterior o una release distinta con la misma secuencia. El agente
  falla cerrado y no publica.
- `SIGHUP` permite al supervisor recargar las claves tras una rotación.

## [0.2.10] - 2026-12-02

### Security

- Los marcadores sin firma dejan de ser el comportamiento por defecto: requieren
  `with_insecure_legacy_markers()` explícito y el agente nunca lo activa.
- Nuevo ancla externa monotónica (`state_anchor_file`) que detecta restauraciones
  completas o parciales del almacén.
- `rollback-to` autoriza y activa un rollback manual con marcador firmado.
- `SIGHUP` hace salir al agente para que el supervisor recargue las claves tras
  una rotación.

## [0.2.9] - 2026-12-02

### Security

- Los marcadores `verified` y `confirmed` se firman con Ed25519. Incluyen
  formato, propósito, versión, SHA-256 del manifiesto y `key_id`, y rechazan
  campos duplicados, desconocidos, firmas inválidas y propósitos cruzados.
- `rotate-manifest` reemite los marcadores válidos con la clave nueva y queda
  preparado para reintentos tras una rotación interrumpida.
- `migrate-marker` reemplaza marcadores legacy de forma explícita y con el
  manifiesto firmado como ancla; la recuperación nunca los migra sola.
- La política de replay se apoya en la secuencia monotónica autenticada y en el
  vínculo marcador-manifiesto; una restauración completa del almacén queda fuera
  del modelo de amenazas sin estado externo.

## [0.2.8] - 2026-12-02

### Added

- `neodns-bind-agent rotate-manifest` re-firma releases desde una clave pública
  anterior verificada, con registro firmado en `rotations` e idempotencia.
- `write_release_file` pasa a `LockedPublisher`, de modo que el tipo exige el
  lock para mutar un manifiesto firmado.

### Fixed

- Las entradas que no son directorios en `releases/` se ignoran al calcular la
  secuencia; un fichero suelto ya no bloquea la publicación.

## [0.2.7] - 2026-12-02

### Security

- Los manifiestos legacy ya no se firman durante la recuperación. La migración
  es un comando explícito que exige el SHA-256 del manifiesto obtenido fuera del
  almacén, valida los hashes y deja un registro firmado.
- `sequence` es obligatorio y está cubierto por el manifiesto firmado en toda
  release activada; un fichero o entrada fuera del manifiesto invalida la
  release.
- La generación de secuencias falla cerrada ante directorios, entradas o
  secuencias ilegibles, y no emite un número si no pudo enumerar el almacén.
- La verificación AXFR compara registros DNS tipados y canónicos: nombres,
  TTL, clase, tipo y RDATA, incluyendo IPv4/IPv6, TXT por segmentos, CAA, DS,
  SSHFP y TLSA.

### Added

- `neodns-bind-agent migrate-manifest` para migrar releases legacy con un
  digest de confianza y una secuencia explícita.

### Changed

- **BREAKING:** el agente exige `manifest_public_key_file`. La clave privada
  debe ser un fichero regular sin permisos de grupo/mundo. En Docker, ajusta el
  propietario a UID 65532 y el modo a `0600`; revisa
  `docs/production-bind.md` antes de actualizar.

## [0.2.6] - 2026-12-02

### Security

- Los manifiestos de release se firman con Ed25519. La clave privada vive fuera
  del almacén y la pública se configura como ancla; recuperación, rollback y
  poda rechazan manifiestos sin firma, con firma inválida o manipulados.
- El agente incluye `keygen` para generar el par de claves sin dependencias
  externas.

## [0.2.5] - 2026-12-02

### Added

- La consola tiene modo claro, oscuro y sistema, persistido en el navegador y
  con los tokens compartidos de NeoUI, como NeoID.
- NeoUI 0.2.3 exporta el set completo de iconos (`SunIcon`, `MoonIcon`,
  `SettingsIcon`, `UsersIcon`, `MoreIcon`, `EditIcon`, `ShieldIcon` y
  `LayersIcon`); NeoDNS consume los del tema desde `@neoui/react`.
- Verificación de contenido opcional por AXFR (`content_verification = "axfr"`):
  el agente compara los registros que BIND sirve con el snapshot y revierte si
  difieren.

### Fixed

- El almacén de publicación rechaza NFS, CIFS/SMB, AFS, 9P y FUSE, donde `flock`
  no es coherente entre hosts, en vez de asumir exclusión mutua.

## [0.2.4] - 2026-12-02

### Fixed

- El lock de publicación se abre con `O_NOFOLLOW`, sin seguir un symlink
  plantado y sin cambiar permisos de otro fichero.
- Los manifiestos antiguos sin `zone_serials` derivan los seriales SOA de los
  ficheros de zona al recuperar.

## [0.2.3] - 2026-12-02

### Fixed

- El agente ya no reporta `applied` si falla la confirmación persistente de la
  release; en ese caso revierte y reporta el fallo.
- `recover()` conserva una release activa aunque no tenga confirmación y no
  borra la release a la que apunta `current`.
- Los marcadores `verified` y `confirmed` se validan contra el manifiesto y se
  escriben de forma idempotente y atómica.
- El rollback se verifica con los seriales de la release anterior y comprueba
  que las zonas eliminadas ya no están cargadas.
- Los reportes pendientes se persisten en `.reports/` y se reintentan tras un
  reinicio.
- El servidor rechaza reportes de versiones atrasadas, deduplica eventos y
  conserva la versión realmente servida frente a intentos fallidos.
- El fast path reconcilia BIND con `reconfig`/`reload` si el serial ya no
  coincide, en vez de quedarse reintentando sin actuar.
- Un fallo de poda no invalida una confirmación ya durable; un fallo al borrar
  un reporte aceptado tampoco convierte la publicación en fallida.
- La recuperación sin `current` no poda la única release disponible.
- El resumen ignora fallos de versiones anteriores y no los confunde con el
  snapshot actual.
- Los errores globales de rollback/verificación no envían nombres de zonas de
  otras organizaciones; se reporta un texto genérico.
- Recuperación ordenada por secuencia persistida en lugar de `mtime`.
- Manifiesto con SHA-256 por fichero; `mark_verified` rechaza contenido alterado.
- `LockedPublisher` obligatorio para mutar el almacén.
- Reintentos acotados de `rndc reconfig` y `reload`.
- Heartbeat y limpieza de `refresh_requested_at` sin perder peticiones
  concurrentes.
- Política explícita de primera publicación sin release previa.
- Toda release usada para recuperación, rollback o pruning debe superar la
  validación del manifiesto, versión, hashes, rutas, ficheros regulares,
  ausencia de symlinks, ficheros no esperados y marcador de confirmación.
- El consumo de `refresh_requested_at` usa una secuencia monotónica
  (`refresh_request_seq`/`refresh_consumed_seq`) en una sola sentencia, sin
  comparar timestamps.
- `next_sequence` detecta desbordamiento y secuencias corruptas, y no reescribe
  el valor anterior.
- Las solicitudes de refresco se entregan al menos una vez hasta que el agente
  las confirma con `ack_refresh_seq`; una respuesta HTTP perdida ya no pierde la
  solicitud.
- Los manifiestos antiguos sin hashes se actualizan en recuperación calculando
  los SHA-256 de los ficheros existentes.
- Una release BIND no se confirma sin el marcador `verified`, y el agente
  comprueba que `rndc zonestatus` cargó el fichero de la release esperada.
- La consola muestra las novedades de la versión actual desde
  `GET /v1/system/changelog`.

### Added

- Tipos de registro CAA, PTR, TLSA, SSHFP y DS con validación canónica y
  renderizado BIND.
- Catálogo de tipos definido en código y expuesto en `GET /v1/record-types`; la
  consola obtiene de ahí los tipos y los campos de prioridad, peso y puerto.
- Tabla `record_type_settings` para ocultar u ordenar tipos por despliegue sin
  tocar el frontend ni el código.
- `PUT /v1/record-types/{code}` para activar o desactivar tipos; exige
  `neodns.admin` y la organización de control. `include_disabled=true` permite
  listar también los desactivados con el mismo permiso.
- Serial SOA persistente y monotónico por zona (`zones.soa_serial`). Se
  incrementa con cada cambio de zona o de sus registros, se publica en el SOA y
  el agente lo verifica con `rndc zonestatus`.

## [0.2.2] - 2026-12-01

### Security

- La organización de control es independiente de la organización OIDC:
  `control.organization_id` autoriza las operaciones globales y el login ya no
  concede administración. Sin ella, las operaciones globales fallan con `403`.
- El login restringido por organización usa `oidc.organization_id` (UUID); el
  slug solo se envía a NeoID.
- El aislamiento multi-tenant y la detección de solapamientos usan
  `organization_id`. Dos organizaciones con el mismo slug no se consideran el
  mismo tenant y un cambio de slug no altera el snapshot ni el ETag.
- Los errores de publicación que pueden contener datos de otro tenant se
  reportan a la API con un texto genérico; el detalle queda en el log del agente.

### Fixed

- Publicación DNS transaccional: releases inmutables, validación completa antes
  de activar, conmutación atómica de `current`, bloqueo entre agentes, rollback
  y recuperación tras reinicio. Una release inválida no sustituye a la última
  confirmada.
- El agente valida el `named.conf` completo (bloque `options` y todas las zonas)
  en lugar de un fragmento de opciones.
- La recuperación prefiere la última release confirmada y repara `current` y
  `current.conf` al arrancar; `named.conf` y los punteros se sincronizan a disco
  antes de activar.

### Changed

- Producción exige `oidc.organization_id` y `control.organization_id`. Un
  despliegue existente debe añadir ambos UUID antes de arrancar; un `[control]`
  con solo slug se rechaza. Consulta `neodns.toml.example` y
  `docs/operations.md`.
- `named.conf` de BIND incluye únicamente `current.conf`; los antiguos
  `zones.conf` y `options.conf` dejan de usarse.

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
