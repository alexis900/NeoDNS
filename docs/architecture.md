# Arquitectura

## Principios

NeoDNS es un monolito modular con cuatro crates y una consola. La dirección de
dependencias es estricta:

```text
neodns-server -> neodns-api -> neodns-auth -> neodns-core
                     \------------^
```

- `neodns-core` no conoce HTTP ni OIDC.
- `neodns-auth` conoce OIDC y sesiones, pero no rutas; delega el protocolo y las
  primitivas de sesión en NeoSDK `0.3.0` (`neoid` + `session`).
- `neodns-api` compone handlers y extractores.
- `neodns-server` lee configuración, conecta PostgreSQL y arranca.

Cada crate posee sus tablas. `neodns-core` escribe `zones`, `records` y
`audit_events`; `neodns-auth` escribe `auth_sessions` y `login_requests`. Ningún
crate escribe tablas de otro.

## Modelo de datos

```text
zones
  id, organization_id, organization_slug, name, description,
  default_ttl, enabled, soa_serial, primary_ns, admin_email,
  soa_refresh, soa_retry, soa_expire, soa_minimum, ns,
  created_by, created_at, updated_at
  unique (organization_id, lower(name))

zone_config_revisions
  id, zone_id -> zones(id) ON DELETE CASCADE, organization_id, action,
  restored_from -> zone_config_revisions(id), config, config_hash,
  actor_id, actor_email, created_at

records
  id, zone_id -> zones(id) ON DELETE CASCADE,
  organization_id, name, type, ttl, value, priority, weight, port,
  created_by, created_at, updated_at
  unique (zone_id, lower(name), type, value, priority, weight, port)

auth_sessions
  id, token_hash, csrf_token, subject_id, organization_id, organization_slug,
  display_name, email, permissions, aal, amr, tokens_ciphertext, tokens_nonce,
  access_expires_at, created_at, last_seen_at, expires_at, revoked_at

login_requests
  state_hash (PK), nonce, verifier_ciphertext, verifier_nonce, created_at, expires_at

dns_settings
  engine (PK), forwarders, recursion, dnssec_validation, listen_addresses,
  allow_transfer, allow_query, listen_on_v6, port, bind_options,
  options_configured, created_at, updated_at

dns_settings_revisions
  id, engine, action, restored_from -> dns_settings_revisions(id),
  config, config_hash, actor_id, actor_email, created_at

audit_events
  id, occurred_at, organization_id, organization_slug, actor_id, actor_email,
  action, resource_type, resource_id, details
```

`organization_id` se denormaliza en `records` para que toda consulta pueda
filtrar por tenant sin un `JOIN`. La clave única de registros usa
`NULLS NOT DISTINCT` para que dos registros idénticos con `priority` nula no se
dupliquen.

## Flujo de login

1. `GET /v1/auth/login` usa `neosdk::neoid` para generar PKCE S256, `state` y
   `nonce`, guarda el verifier cifrado y responde con un redirect 303 a NeoID.
2. NeoID autentica, aplica `access_policy = roles`, muestra consentimiento y
   redirige a `/v1/auth/callback` con el código.
3. El callback comprueba que `state` coincide con la cookie, consume el
   `login_request` y canjea el código con NeoSDK `neoid`.
4. NeoSDK valida la firma RS256 contra JWKS, emisor, audiencia, expiración y
   `nonce` del ID token, consulta UserInfo y normaliza `sub`, `org`, `org_id`,
   `permissions`, `aal` y `amr`. NeoID comprueba ahí firma, revocación y sesión
   viva.
5. NeoDNS crea una sesión local usando `neosdk::session`: tokens opacos de
   256 bits, hash SHA-256, CSRF de doble envío y `TokenCipher` para los tokens
   en reposo; conserva su propia tabla, política de revalidación y cookies
   configurables `neodns_session`/`neodns_csrf`.

## Flujo de una petición

```text
Cookie neodns_session
  -> CurrentSession (extractor)
     -> hash SHA-256 del token
     -> SELECT ... WHERE revoked_at IS NULL AND expires_at > now()
     -> descifra tokens con AES-256-GCM y AAD = id de sesión
     -> si el access token caduca, refresca y actualiza UserInfo
     -> si venció sessions.revalidate_seconds, revalida con UserInfo
     -> si el método muta, compara X-CSRF-Token con la cookie CSRF
  -> handler
     -> principal.require(Permission::…)
     -> servicio de dominio con organization_id de la sesión
```

No existe ningún endpoint que reciba `organization_id`. Los servicios de
dominio reciben el tenant como parámetro obligatorio y filtran todas las
consultas por él. Un recurso de otra organización se comporta como inexistente
(`404`), no como prohibido, para no filtrar su existencia.

## Organización OIDC y organización de control

Son dos decisiones distintas y tienen configuración distinta:

- `oidc.organization` / `oidc.organization_id` restringen qué organización puede
  autenticarse. En producción el UUID es obligatorio; el slug se envía a NeoID y
  el UUID es la comprobación estable.
- `control.organization_id` autoriza las operaciones de instalación: ajustes del
  motor y reintento de publicación. `control.organization` es un slug opcional
  que se contrasta, nunca la fuente de autorización.
- Si no hay organización de control, `require_control_organization` devuelve
  `403`: no existe un modo "sin restricción". Permitir varias organizaciones en
  OIDC no las convierte en administradoras.
- Sesiones y login guardan `organization_id` y `organization_slug`; el refresco
  compara el UUID y revoca la sesión si cambia.

## Sesiones

- Cookie de sesión: 32 bytes aleatorios en base64url generados con
  `neosdk::session::new_session_material`; en base de datos solo se guarda su
  SHA-256 de NeoSDK.
- CSRF: doble envío. La cookie `neodns_csrf` es legible por la SPA; la cabecera
  `X-CSRF-Token` se verifica con `neosdk::session::verify_csrf`. Se exige en
  `POST`, `PUT`, `PATCH` y `DELETE`.
- Tokens: JSON `{access_token, refresh_token, id_token, access_expires_at}`
  cifrado con `neosdk::TokenCipher` (AES-256-GCM/HKDF). El AAD es el UUID de la
  sesión, de modo que un ciphertext movido a otra fila no descifra. Las sesiones
  creadas con el formato local anterior se consideran inválidas y requieren un
  nuevo login tras actualizar.
- Renovación: cuando faltan menos de 30 segundos, se canjea el refresh token.
  NeoID lo rota; NeoDNS guarda el nuevo y actualiza permisos y organización. Si
  la organización cambia, la sesión se revoca.
- Revalidación: cada `sessions.revalidate_seconds` (30 por defecto) se consulta
  UserInfo con el access token actual, sin rotarlo. Los permisos, `aal`, `amr`,
  nombre y correo se actualizan. Un `401`/`403` revoca la sesión local; un fallo
  transitorio del proveedor se registra y se reintenta en el siguiente intervalo.
- Rate limiting: ventana fija de 60 s por IP en `/v1/auth/login`,
  `/v1/auth/callback` y el resto de `/v1/`. `/healthz` nunca se limita. El
  limitador es en proceso y usa la última entrada de `X-Forwarded-For` solo si
  `rate_limit.trust_forwarded_for` está activo.
- Logout: revoca la fila local, revoca el refresh token en NeoID y devuelve la
  URL de `end_session` con `id_token_hint` para cerrar también la sesión del OP.

## Plano de control DNS

- **Preview** (`POST /v1/dns/preview`): valida los ajustes propuestos con el
  mismo validador que `PUT /v1/settings/dns`, renderiza `named.conf` con la
  función que usa el agente y devuelve el diff y las zonas afectadas. No escribe
  en la base de datos ni crea releases. Exige `settings.read` más la
  organización de control, porque el snapshot es global. Con
  `validate_with_agent` encola un comando `validate` (requiere
  `publication.control`); el agente renderiza en un directorio temporal, ejecuta
  `named-checkzone` y `named-checkconf` y publica el resultado. El cliente
  consulta `GET /v1/dns/commands/{id}`.
- **Freeze/resume** (`/v1/dns/engine/freeze|resume`): mientras está congelado,
  `GET /v1/dns/snapshot` responde `423`; el agente conserva la release activa y
  reintenta en el siguiente ciclo. Exige `publication.control`, la organización
  de control y deja evento de auditoría.
- **Comandos** (`/v1/dns/commands`): el servidor encola `rollback`, `reload`
  (global o por zona), `notify` o `validate`; el agente los reclama en el
  heartbeat y reporta el resultado con el token de servicio. Un comando `running` de un agente caído vuelve a `pending`
  a los 10 minutos. Un rollback congela primero la publicación para que el
  siguiente sync no vuelva a publicar el estado actual de la base de datos.
- **Estado del motor** (`/v1/dns/engine/status`): el agente envía cada
  `status_interval_seconds` la versión de BIND, la salida de `rndc status` y el
  serial de cada zona, además del uptime y el último `last configured`; el
  servidor compara el serial servido con el deseado.
- **Capacidades** (`GET /v1/settings/dns/capabilities`): el agente reporta en
  el heartbeat la versión del motor, la versión del esquema y las secciones de
  opciones que entiende. Si no hay agente o no ha declarado capacidades se usa
  la matriz estática mínima. La consola desactiva el formulario cuando el
  esquema del agente es incompatible. `BindOptions` separa las secciones
  estables `options`, `security`, `logging`, `statistics`, `dnssec` y `views`;
  claves desconocidas se rechazan tanto en la API como en el snapshot.
- **Historial de configuración** (`GET /v1/settings/dns/revisions`): cada
  guardado de ajustes escribe una revisión inmutable con el JSON canónico y su
  SHA-256. `GET .../{id}` devuelve el diff contra la configuración actual y
  `POST .../{id}/restore` crea una revisión nueva con la configuración
  seleccionada; no reescribe la historia. `options_configured` distingue una
  instalación que aún usa el fallback de `agent.toml` de una que ya guardó los
  ajustes desde la consola.
- **SOA, NS y glue por zona**: las columnas opcionales `primary_ns`,
  `admin_email`, `soa_refresh`, `soa_retry`, `soa_expire`, `soa_minimum` y `ns`
  viajan en el snapshot. Si son nulas, el agente usa sus valores de instalación.
  `soa_minimum` es el TTL negativo. `GET /v1/zones/{id}/warnings` y el preview
  devuelven avisos no bloqueantes de glue, NS externos, duplicados, CNAME en el
  ápice y DS sin delegación; no impiden guardar, pero `named-checkzone` sigue
  siendo la validación final de la publicación.
- **Historial de configuración de zona** (`GET
  /v1/zones/{id}/config-history`): cada alta o cambio de zona escribe una
  revisión inmutable con hash SHA-256 y diff; `POST .../{revision_id}/restore`
  crea una revisión nueva, incrementa el serial y queda auditado.
- **Zonas desactivadas**: `zones.enabled = false` conserva registros e historial
  pero excluye la zona de todos los snapshots.
- **Historial de registros**: cada mutación de registro escribe una revisión
  inmutable en `record_revisions`. La restauración recrea registros borrados con
  su id original o actualiza los existentes, incrementa el serial y deja una
  revisión `restored`.

## Permisos

| Permiso | Uso |
|---|---|
| `neodns.zone.read` | Listar y consultar zonas |
| `neodns.zone.write` | Crear, actualizar y eliminar zonas |
| `neodns.record.read` | Listar y consultar registros |
| `neodns.record.write` | Crear, actualizar y eliminar registros |
| `neodns.settings.read` | Consultar configuración y auditoría |
| `neodns.settings.write` | Modificar configuración (reservado) |
| `neodns.publication.control` | Congelar/reanudar publicación y enviar comandos al agente |
| `neodns.admin` | Administración avanzada (reservado) |

Los permisos efectivos los calcula NeoID. NeoDNS no amplía permisos: un
`neodns.admin` sin `neodns.zone.write` no puede escribir zonas. La matriz de
roles documentada es `role_permissions` en `neodns-core`.

## Validación DNS

- Nombres ASCII, etiquetas de 1 a 63 caracteres, nombre completo de hasta 253.
- Zona normalizada a minúsculas y sin punto final.
- Registro relativo a la zona; `@` o vacío para el ápice.
- Comodín solo como primera etiqueta y nunca solo (`*` no; `*.apps` sí).
- Etiquetas `_service` solo para SRV.
- A/AAAA canónicas con `std::net`; CNAME/NS/MX/SRV exigen hostname válido.
- CNAME no puede estar en el ápice ni convivir con otro registro del mismo
  nombre.
- TTL entre 0 y 604800; TXT hasta 4096 bytes y sin NUL.
- El catálogo de tipos se define en `neodns-core` (tipo, descripción y campos) y
  se expone en `GET /v1/record-types`; no hay una lista fija en el frontend. La
  tabla `record_type_settings` solo guarda overrides de despliegue (`enabled`,
  `sort_order`). Un código sin implementación en el núcleo se ignora, de modo que
  la base de datos no puede ofrecer tipos que el código no sepa validar.

## Publicación DNS

NeoDNS es el plano de control; el motor DNS es un adaptador. El contrato es un
snapshot versionado que no contiene detalles de BIND, PowerDNS ni de un servidor
propio.

```text
NeoDNS core
  zones + records
       |
       v
GET /v1/dns/snapshot (token de servicio)
       |
       v
DnsPublisher
  ├── FilePublisher  (ficheros normalizados)
  ├── BIND adapter   (ficheros + rndc)
  ├── PowerDNS       (API HTTP)
  └── servidor propio (snapshot pull)
```

- `Snapshot { version, generated_at, zones, settings }`; cada zona incluye
  `organization_id`, `organization_slug`, `name`, `default_ttl`, `soa_serial`
  y sus registros.
  `organization_id` es la identidad de aislamiento; el slug es solo
  presentación. `settings` lleva forwarders, recursión, validación DNSSEC,
  direcciones de escucha, puerto, `allow-query`, ACL de transferencia y el
  bloque estructurado `bind_options` del motor configurado. Las opciones de
  comportamiento del agente viajan en el snapshot;
  `agent.toml` solo actúa como fallback para snapshots anteriores a 0.6 o hasta
  el primer guardado de la configuración desde la consola.
- `version` es un SHA-256 del contenido, incluidos los ajustes del motor y el
  serial SOA; se usa como `ETag` y token de reconciliación. El slug no participa
  en el hash: un cambio de nombre visible no altera la versión ni el aislamiento.
- Cada zona guarda un `soa_serial` persistente que solo avanza: se inicializa al
  crear la zona y se incrementa en la misma transacción que cualquier alta,
  cambio o baja de registros, o cambio de la zona. El publicador usa ese valor
  en el SOA y el agente verifica el serial cargado contra él, no contra el hash
  del snapshot.
- `GET /v1/dns/snapshot` exige `Authorization: Bearer ...` con
  `dns.snapshot_token`; no acepta sesiones de usuario.
- `DnsPublisher` declara `EngineInfo`, `EngineCapabilities`, `apply` y el estado
  de publicación. `neodns-core` no depende de `neodns-dns`.
- `POST /v1/dns/publications` recibe el resultado por zona del agente y lo guarda
  en `dns_publications`, con historial append-only en
  `dns_publication_events`. `GET /v1/services` agrega versión aplicada, drift,
  zonas pendientes, último error y estado por zona.
- `POST /v1/dns/heartbeat` mantiene `dns_agents`; sin latido reciente la consola
  marca el agente como `stale`. `POST /v1/dns/publications/retry` pide al agente
  que ignore su ETag y reaplique el snapshot.
- `FilePublisher` publica por releases inmutables. `stage` escribe
  `releases/<versión>-<uuid>/zones/<zone>.zone`, `manifest.json` y (el agente)
  `named.conf`; `activate` conmuta el symlink `current` con un solo `rename(2)`;
  `confirm` marca la release y poda las antiguas; `rollback` devuelve `current`
  a la release anterior. `FakePublisher` se usa en tests.
- `neodns-bind-agent` descarga el snapshot, escribe un único `named.conf` con el
  bloque `options` y todas las zonas, valida el candidato y ejecuta
  `rndc reconfig` + `rndc reload <zona>` directamente. No usa shell ni una API
  de BIND.
- Activación: `current.conf` es un symlink fijo a `current/named.conf`; solo se
  conmuta `current`. Las rutas de las zonas dentro de `named.conf` son absolutas
  y específicas de la release, de modo que configuración y ficheros cambian
  juntos. No hay ventana de conjunto parcialmente activo.
- Concurrencia y recuperación: el agente toma un `flock` exclusivo (`.publish.lock`),
  conserva la release anterior hasta confirmar, elimina candidatos abandonados
  al arrancar y repara `current` desde la release confirmada más reciente cuando
  el puntero está roto. Si `current` apunta a una release válida pero sin
  confirmar, **no la revierte**: BIND puede estar sirviéndola y el agente
  reconcilia el motor en el siguiente ciclo.
- Marcadores persistentes por release: `verified` se escribe tras comprobar el
  serial en BIND y `confirmed` solo después. Ambos se validan contra el
  `manifest.json`; un marcador vacío o de otra versión no cuenta. `confirm` es
  idempotente y se escribe con archivo temporal + `rename` + `fsync`.
- El manifiesto incluye SHA-256 por fichero (zonas y `named.conf`). Una release
  con contenido alterado no se marca como verificada ni confirmada.
- Las releases tienen una `sequence` persistida y la raíz un contador
  `.sequence`; la recuperación ordena por esa secuencia, no por `mtime`. Las
  releases antiguas sin secuencia usan `mtime` como fallback.
- Las operaciones que mutan el almacén solo se exponen desde
  `LockedPublisher`, que requiere el `flock` exclusivo.
- Una release ya activa, verificada y con la misma versión no se vuelve a
  recargar: el agente confirma si falta y reenvía el reporte.
- Los reportes se persisten antes de enviarse en `<zones>/.reports/` y solo se
  eliminan tras un 2xx. Al arrancar se reintentan los pendientes. El servidor
  rechaza reportes de versiones atrasadas y conserva `serving_version` separada
  de la versión del último intento.
- La integridad de una release se valida completa: manifiesto, versión, hashes
  SHA-256, rutas relativas, ficheros regulares, ausencia de symlinks, ficheros
  no listados y marcadores. Las releases corruptas se excluyen de recuperación,
  rollback y pruning.
- Las solicitudes de refresco usan una secuencia monotónica
  (`refresh_request_seq`/`refresh_consumed_seq`) y un ACK del agente
  (`ack_refresh_seq`) tras reaplicar. La entrega es at-least-once; la
  reaplicación es idempotente. `refresh_requested_at` se conserva solo como
  compatibilidad/observabilidad y no decide el consumo.
- `next_sequence` usa `checked_add`: un desbordamiento o secuencia corrupta es
  un error explícito y no reescribe el valor anterior.
- La historia de publicación es idempotente por
  `(engine, zone_id, version, state)`; los reintentos no duplican eventos.
- Antes de `rndc`, valida cada zona con `named-checkzone` y el `named.conf`
  completo con `named-checkconf`. Después verifica el serial cargado con
  `rndc zonestatus`; `applied` implica que BIND cargó esa versión, no solo que
  `rndc` respondió. Un fallo de activación, recarga o verificación restaura la
  release anterior, la recarga y verifica sus seriales antes de darla por
  recuperada. `applied` solo se reporta después de que `verified` y `confirmed`
  estén persistidos.
- El agente se ejecuta como UID `65532` y el volumen de zonas se prepara con ese
  propietario.
- El snapshot es de instalación completa: incluye todas las organizaciones. Si
  dos organizaciones usan el mismo nombre de zona, el publicador rechaza el
  snapshot completo con `duplicate zone name` antes de escribir ficheros; no se
  aplica una unicidad global en la base de datos porque el nombre solo colisiona
  al publicar en un motor DNS concreto.
- Los valores TXT solo admiten texto imprimible: los caracteres de control
  (CR, LF, CRLF, tabulador, NUL, DEL) se rechazan en la validación del dominio y
  el adaptador BIND escapa comillas, barras y bytes no imprimibles, además de
  dividir en cadenas de 255 bytes.

## Auditoría

Cada escritura y cada login/logout inserta en `audit_events` dentro de la misma
transacción que el cambio. La tabla tiene un trigger que rechaza `UPDATE` y
`DELETE`. Cada fila guarda `prev_hash` y `hash`: SHA-256 sobre el evento
canónico y el hash anterior. La cabecera `audit_chain_head` serializa las
inserciones y detecta truncaciones. `neodns-server audit verify` recorre la
cadena y falla con código distinto de cero ante una alteración, un borrado o una
reordenación. `migrate` rellena la cadena solo la primera vez, cuando la
cabecera aún está a cero; una cadena ya inicializada nunca se reescribe
automáticamente.

## Integración opcional con NeoServer

NeoDNS mantiene su propio dominio y persistencia; el arnés `tools/neoserver-validation` (workspace
independiente, NeoSDK `v0.3.0`) compila `neodns-core::Zone` contra `neosdk-neoserver` v1 y valida
el contrato contra un servidor simulado: capabilities, bearer delegado, paginación por cursor, ETag/If-Match,
`Idempotency-Key` y errores `problem+json`.

```bash
cargo test --manifest-path tools/neoserver-validation/Cargo.toml
```
