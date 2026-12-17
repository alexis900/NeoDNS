# Seguridad

## Modelo de confianza

- **NeoID** es la única autoridad de identidad, organización y permisos. NeoDNS
  no guarda contraseñas, factores MFA ni sesiones de identidad.
- **PostgreSQL** guarda el estado de NeoDNS, incluidos tokens cifrados. Su
  acceso debe limitarse a la aplicación y a los operadores.
- **El navegador** nunca recibe access tokens, refresh tokens ni el ID token.
  Solo recibe la cookie de sesión `HttpOnly` y la cookie CSRF legible.
- **La red** debe servir la consola por HTTPS. En producción la configuración
  falla si el issuer, la redirect URI o `public_url` no son HTTPS.

## Controles

| Control | Implementación |
|---|---|
| Login | Authorization Code + PKCE S256, `state` de un solo uso y `nonce` |
| Validación del ID token | NeoSDK `neoid`/`oidc`: firma RS256/JWKS, issuer, audience, exp y nonce |
| Permisos | Claim `permissions` de UserInfo, comprobado en cada handler |
| Organización | Derivada de la sesión; nunca del cliente |
| Sesión | Token opaco de 256 bits y hash SHA-256 de `neosdk::session` |
| Cookie | `HttpOnly`, `SameSite=Lax`, `Path=/`, `Secure` en producción |
| CSRF | Doble envío `neodns_csrf` + `X-CSRF-Token` verificado con `neosdk::session::verify_csrf` en métodos mutantes |
| Tokens en reposo | `neosdk::TokenCipher` AES-256-GCM/HKDF con AAD = id de sesión |
| Renovación | Refresh token rotado por NeoID; se revalida UserInfo |
| Revalidación | UserInfo cada `sessions.revalidate_seconds`; un `401` revoca la sesión |
| Rate limiting | Ventana fija por IP en login y API; `429` con `Retry-After` |
| Preview | Render y diff sin escrituras; solo organización de control |
| Validación de preview | Comando `validate` con `publication.control`; directorio temporal y sin activación |
| Controles de motor | `publication.control`, auditoría y freeze fail-closed |
| Comandos de agente | Allowlist (`rollback`/`reload`/`notify`/`validate`), token de servicio, resultado acotado |
| Historial | Revisiones por tenant; restaurar exige `record.write` |
| Historial de configuración | Revisiones inmutables con hash; listar y restaurar exige `settings.read`/`settings.write` y organización de control |
| Historial de configuración de zona | Revisiones por zona y organización; leer exige `zone.read` y restaurar `zone.write`; el aislamiento se comprueba en cada consulta |
| SOA/NS por zona | Campos validados en el backend, renderizados con escape y avisos de glue no bloqueantes |
| Capacidades del agente | Solo organización de control; se filtran secciones desconocidas y se acotan versiones antes de guardarlas |
| Secciones de opciones | `BindOptions` y la API rechazan claves desconocidas; sin esquema abierto |
| Logout | Revoca sesión local y refresh token; `end_session` con `id_token_hint` |
| Aislamiento | Toda consulta filtra por `organization_id` de la sesión |
| Auditoría | Append-only por trigger, cadena SHA-256 y `audit verify` |
| Cabeceras | `nosniff`, `DENY`, `no-referrer`, CSP restrictiva, `no-store` en `/v1/` |
| Cuerpo | Límite de 256 KiB y timeout de 30 s |

## Invariantes

1. Ningún DTO de entrada tiene `organization_id`.
2. Ninguna consulta de tenant se ejecuta sin `organization_id` de la sesión.
3. Todo handler declara y comprueba su permiso antes de tocar datos.
4. Un recurso de otra organización devuelve `404`, no `403`.
5. Las cookies de sesión y login son `HttpOnly`; la de CSRF no, por diseño.
6. Los logs no incluyen tokens, secretos del cliente ni cuerpos completos.
7. Los errores internos se registran y se devuelven como problema genérico.
8. La clave de sesión tiene exactamente 32 bytes y no se commitea.
9. Los comandos del agente no aceptan shell ni rutas arbitrarias: solo
   `rollback` con nombre de release validado, `reload` y `notify` con zona
   normalizada.
10. El historial y la restauración filtran por `organization_id` de la sesión y
    nunca aceptan el tenant del cliente.

## Publicación DNS

- `GET /v1/dns/snapshot` usa un **token de servicio**, no una sesión de usuario.
  El token se compara en tiempo constante y se configura con
  `dns.snapshot_token`/`dns.snapshot_token_file`.
- Sin token configurado el endpoint responde `503`; con token incorrecto, `401`.
- El snapshot incluye **todas las organizaciones** de la instalación. Es un
  contrato de despliegue: no debe exponerse a Internet ni entregarse a un motor
  sin una red o credencial de servicio.
- El reporte de publicación usa el mismo token de servicio y solo admite el
  `engine` configurado. Cada `zone_id` debe existir; no se aceptan estados
  arbitrarios.
- El heartbeat usa el token de servicio; sin latido reciente el motor se marca
  `stale`. El reintento exige `neodns.publication.retry`.
- La pestaña Servicios exige `neodns.services.read`; la publicación y el agente,
  `neodns.publication.read`; la configuración del motor, `settings.read` y
  `settings.write`. Los ajustes globales y el reintento solo los puede usar la
  organización de control, identificada por `control.organization_id`; el resto
  de organizaciones solo ve sus propias zonas y publicaciones. Sin organización
  de control las operaciones globales devuelven `403` (fail-closed). Los ajustes
  se validan antes de publicarse y el agente los valida otra vez con
  `named-checkconf`.
- `oidc.organization_id` restringe el login por UUID. `oidc.organization` solo es
  la pista enviada a NeoID; un login con otro `org_id` se rechaza aunque el slug
  coincida. Son claves independientes de `[control]`.
- Dos organizaciones no pueden publicar zonas con el mismo nombre ni una zona
  ancestro/descendiente de la otra; la publicación falla completa antes de
  escribir ficheros para evitar que un tenant suplante el espacio de nombres de
  otro. La comparación usa `organization_id`; dos organizaciones con el mismo
  slug siguen siendo tenants distintos.
- El agente BIND corre sin privilegios, valida cada zona con `named-checkzone` y
  exige que `rndc zonestatus` confirme el serial antes de reportar `applied`.
- La publicación es transaccional: candidato completo en `releases/`, validación
  de todas las zonas y del `named.conf`, activación con un único `rename(2)` del
  symlink `current`, y rollback a la release anterior si falla la recarga o la
  verificación. Un candidato inválido no sustituye nunca a la última release
  confirmada.
- El agente no reporta `applied` hasta que la release tiene los marcadores
  `verified` y `confirmed` persistidos y validados contra el manifiesto. Un
  fallo de confirmación provoca rollback y reporte de fallo, nunca `applied`.
- La recuperación no revierte una release activa solo por no estar confirmada:
  BIND puede estar sirviéndola. El agente repara punteros roto y reconcilia BIND
  explícitamente; el rollback se verifica con los seriales de la release
  anterior y con la ausencia de zonas eliminadas.
- Los reportes pendientes se guardan en `.reports/` antes del POST y solo se
  borran tras un 2xx. El servidor rechaza versiones atrasadas, conserva la
  versión servida frente a intentos fallidos y deduplica el historial.
- El agente toma un `flock` exclusivo, elimina candidatos abandonados y repara
  `current` al arrancar. Las rutas de zona se validan y las releases usan
  directorios creados por el propio agente, sin seguir symlinks ajenos.
- El agente exige HTTPS para el token de servicio; `allow_insecure_http` es una
  excepción explícita de desarrollo. Rechaza credenciales en la URL.
- Un reporte de publicación fallido se reintenta con backoff acotado y el agente
  no confirma el ETag hasta que el servidor lo acepta, de modo que un corte de
  red no pierde el estado.
- `rndc`, `named-checkzone` y `named-checkconf` se ejecutan con timeout y
  `kill_on_drop` para que un proceso bloqueado no detenga al agente.
- El adaptador debe rechazar nombres de zona duplicados entre organizaciones.
- Rota el token como cualquier secreto: nuevo valor, reinicio y retirada del
  anterior.

## Límites conocidos

- **Revocación acotada por la revalidación:** la sesión local consulta UserInfo
  cada `sessions.revalidate_seconds` (30 s por defecto) y no en cada petición.
  Una revocación en NeoID deja de ser efectiva en ese intervalo. Si el proveedor
  no responde, la revalidación es fail-open durante un intervalo (se registra el
  intento para no saturar NeoID) y la sesión sigue limitada por su caducidad
  absoluta y por el logout local. `sessions.revalidate_seconds = 0` desactiva la
  revalidación, pero producción lo rechaza.
- **Rate limiting en proceso:** el límite de login (`rate_limit.login_per_minute`)
  y el del resto de la API (`rate_limit.api_per_minute`) es una ventana fija de
  60 s en memoria, por IP de cliente. Protege una instancia; un despliegue con
  varias réplicas necesita un almacén compartido. Detrás del proxy hay que
  activar `rate_limit.trust_forwarded_for` para usar la IP real (la última
  entrada de `X-Forwarded-For`).
- **Verificación de contenido:** con `content_verification = "rndc"` (por
  defecto) el agente comprueba el serial SOA cargado, la ausencia de zonas
  eliminadas y los hashes del manifiesto (zonas y `named.conf`). Con
  `content_verification = "axfr"` además transfiere cada zona desde BIND y
  compara registros DNS tipados (owner, TTL, clase, tipo y RDATA), no texto:
  nombres sin distinguir mayúsculas, IPv4/IPv6 normalizadas, TXT por segmentos,
  CAA, DS, SSHFP y TLSA canónicos. Requiere `allow-transfer` limitado al agente
  y `dig` en la imagen. Se ejecuta en cada publicación y en la vía rápida de
  arranque/reconciliación; un ciclo 304 sin snapshot nuevo no revalida el
  contenido. Una diferencia semántica o una respuesta malformada fuerza
  rollback y reporte de fallo.
- **Fallo transitorio de `rndc`:** hay tres intentos con backoff para `reconfig`
  y `reload`. Un fallo que dure más puede provocar rollback.
- **Orden de recuperación:** las releases confirmadas se ordenan por una
  secuencia persistida (`.sequence` y `sequence` por release); `mtime` solo
  desempata secuencias iguales. Toda release activada debe declarar `sequence`
  en el manifiesto firmado. Un contador raíz corrupto, una entrada ilegible o
  una secuencia inválida abortan la operación: nunca se sustituyen por cero ni
  se ignora la release para seguir emitiendo números.
- **Integridad del manifiesto:** el manifiesto incluye SHA-256 por fichero y una
  firma Ed25519 sobre el documento sin el campo `signature`. La clave privada
  vive fuera de `zones_dir` y la pública se configura como ancla externa; una
  release truncada, modificada, sin firma, con firma inválida, rutas inseguras,
  symlinks o ficheros no listados se rechaza antes de recuperar, revertir o
  podar. Las releases legacy sin firma **no** se migran durante la recuperación
  ni el rollback: quedan fuera de recuperación, confirmación y poda hasta que un
  operador ejecute `neodns-bind-agent migrate-manifest` con el SHA-256 del
  manifiesto obtenido fuera del almacén. Sin ese ancla externa la procedencia no
  puede demostrarse y la migración se rechaza. La migración toma el mismo
  `.publish.lock` que el agente, valida que la secuencia no esté duplicada y
  conserva las releases legacy confirmadas más recientes (hasta el límite de
  retención) durante la poda hasta que se migren o se retiren manualmente. Rotar la clave invalida las releases antiguas: no
  hay re-firma automática: usa `rotate-manifest` con la clave pública anterior
  o republica con la clave nueva.
- **Marcadores firmados:** `verified` y `confirmed` son JSON versionado con
  `format_version`, `marker_type`, `release_version`, `manifest_sha256`,
  `key_id` y firma Ed25519. La firma cubre todos los campos salvo `signature`;
  se rechazan formatos desconocidos, campos duplicados o extra, propósitos
  cruzados, claves ajenas y hashes de manifiesto distintos. Se escriben con
  permisos `0600`, temporal, `fsync`, rename atómico y verificación posterior.
  Los marcadores legacy en texto plano no se aceptan en producción: se migran
  solo con `migrate-marker` usando el manifiesto firmado como ancla.
- **Estado activo:** el heartbeat solo comunica una release si `current` apunta
  a un directorio real, su manifiesto y hashes son válidos, tiene secuencia y
  marcadores `verified`/`confirmed` firmados, y el ancla no apunta a una
  secuencia superior. Un `current` ausente con estado previo, una release
  pendiente de confirmación o un ancla corrupta son errores; el agente no
  arranca el ciclo de heartbeat.
- **Replay:** la secuencia de activación es monotónica y está dentro del
  manifiesto firmado. Un `current` que apunta a una release con secuencia menor
  que la máxima confirmada se rechaza en la recuperación salvo que exista un
  marcador `rollback` firmado, emitido solo por `rollback()` y consumido por la
  siguiente confirmación. Así un rollback autorizado se distingue de reapuntar
  `current` a una release histórica y no queda una autorización permanente.
  No hay comando de rollback manual: para volver a una versión anterior se
  publica de nuevo o se usa el rollback automático ante un fallo. Los
  marcadores quedan ligados al hash exacto del manifiesto y no se pueden
  trasplantar entre releases ni reutilizar cambiando el propósito. Una
  restauración completa del almacén (manifiestos, secuencia, marcadores y
  `current`) a un estado anterior no puede detectarse sin un estado externo
  independiente. Si el atacante borra las releases o marcadores confirmados más
  nuevos, el máximo local baja y la detección de replay deja de tener evidencia;
  por eso la garantía se limita a un almacén con su historial intacto. La
  restauración completa o parcial del almacén queda fuera del modelo y se
  documenta como límite. `FilePublisher` sin claves ya no acepta marcadores por
  defecto: requiere `with_insecure_legacy_markers()` explícito, que el agente
  nunca activa.
- **Ancla externa:** `state_anchor_file` registra fuera del almacén la última
  release confirmada y su secuencia. Además, el heartbeat envía esa release y
  secuencia a NeoDNS, que mantiene un suelo monotónico por motor. Si el agente
  presenta una secuencia anterior o una release distinta con la misma secuencia,
  el servidor responde `restore_detected` y el agente falla cerrado. Esto cubre
  la restauración conjunta del almacén y del ancla local; solo quedaría fuera un
  compromiso del propio servidor o de la base de datos.
- **Rollback manual:** `rollback-to` lee `snapshot.json` de una release
  confirmada, crea una candidata nueva con secuencia nueva y la publica por el
  flujo normal: checkzone, checkconf, activación, reconfig, reload, verificación,
  marcadores y ancla. No modifica la release histórica ni reutiliza secuencia.
- **Permisos del almacén:** el agente exige que la raíz y `releases/` sean
  directorios reales, propiedad de su UID y sin escritura de grupo/mundo. Un
  escritor con la misma UID que ignore `.publish.lock` no se puede bloquear por
  completo, pero cualquier estado incoherente falla en la verificación de
  hashes, marcadores, AXFR, ancla local o suelo del servidor.
- **Bloqueo:** `flock` protege al agente y las operaciones que mutan el almacén
  exigen un `LockedPublisher`. El lock se abre con `O_NOFOLLOW` y el agente
  rechaza NFS, CIFS/SMB, AFS, 9P y FUSE, donde `flock` no es coherente entre
  hosts; el almacén debe estar en un filesystem local. Una escritura manual
  fuera del agente no toma el lock: los hashes del manifiesto la detectan en la
  siguiente recuperación y, con `content_verification = "axfr"`, también se
  detecta lo que BIND esté sirviendo.
- **Invariantes del publicador:** `FilePublisher` es genérico y `apply` puede
  confirmar sin marcador `verified`; el agente BIND siempre llama a
  `mark_verified` y exige `named.conf` hasheado antes de `confirm`. Un consumidor
  nuevo de la librería debe respetar ese orden.
- **Refresh at-least-once:** la solicitud se reentrega hasta que el agente la
  confirma con `ack_refresh_seq`. Un reinicio o una respuesta perdida provocan
  una reaplicación idempotente, no una pérdida silenciosa.
- **Restricción de login no retroactiva:** endurecer `oidc.organization_id` no
  revoca de inmediato las sesiones ya emitidas de otras organizaciones. Si su
  UserInfo sigue devolviendo el `org_id` anterior, la revalidación las revoca en
  el siguiente intervalo; mientras tanto siguen vigentes hasta su caducidad
  (12 h por defecto). No concede administración global, que depende de
  `control.organization_id`.
- **Preview asíncrono:** la validación con `named-checkconf` la ejecuta el
  agente, así que requiere un ciclo de heartbeat y un comando; no es síncrona.
  El payload de validación está limitado a 512 KiB y 1000 zonas, y el agente
  valida los nombres de zona antes de escribir el directorio temporal.
- **Comandos at-least-once:** un comando que queda `running` se reintenta a los
  10 minutos; rollback, reload y notify son idempotentes, pero el resultado
  puede repetirse. Los comandos son por motor y no hay cola multi-agente.
- **Un motor por despliegue:** el estado, el freeze y los comandos usan
  `dns.engine`; varias réplicas o motores siguen necesitando una instancia por
  motor.
- **Verificación bajo demanda:** la cadena SHA-256 se comprueba con
  `neodns-server audit verify`; `serve` no la recorre en cada arranque para no
  añadir latencia. Un fallo de verificación no reescribe la cadena.
- **Sin rotación de la clave de sesión:** cambiar `sessions.key` invalida todas
  las sesiones. No hay versionado de clave.
- **Sin step-up:** NeoDNS no exige un segundo factor reciente para operaciones
  destructivas. La política MFA se aplica en NeoID durante el login.
- **Sin firma DNSSEC:** 0.2 publica zonas y puede activar la validación DNSSEC
  del motor, pero no gestiona claves ni firma zonas.
- **Sin paginación:** las listas devuelven todos los elementos del tenant.
- **Publicación fail-closed:** si una zona no valida o hay una colisión de
  nombres, el agente no recarga ninguna zona y conserva el estado anterior de
  BIND. Un tenant puede bloquear la publicación global hasta corregir su zona;
  es el precio de no publicar un conjunto parcial o incoherente.
- **Atomicidad limitada al filesystem:** el cambio de `current` es un
  `rename(2)` atómico porque releases y symlink viven en el mismo directorio y
  filesystem. No se garantiza atomicidad si un operador monta `releases/` o
  `current` en filesystems distintos; el agente lo rechaza al exigir directorios
  reales bajo la raíz. La durabilidad frente a corte de energía depende de las
  garantías de `fsync` del sistema de archivos.
- **Rollback sin versión previa:** en la primera publicación no hay release a la
  que volver. Si BIND rechaza la recarga o `rndc`, el agente deja el candidato
  validado en disco y reporta el fallo; no borra la única configuración
  disponible. El disco puede apuntar a una release que BIND no cargó en memoria
  hasta que el siguiente ciclo lo reintente o BIND se reinicie.
- **Snapshot vacío:** un snapshot con cero zonas activa una release vacía; no hay
  comprobación de cordura por caída brusca del número de zonas.
- **Token de servicio global:** da acceso de lectura al snapshot completo de
  todas las organizaciones. No tiene rotación ni ámbito por motor.
- **Una sola instancia:** la renovación de sesión se serializa con un lock en
  memoria por sesión, y el mapa se poda cuando no hay esperas activas. Con
  varias réplicas haría falta un bloqueo en base de datos o introspección;
  0.2 está pensada para una instancia.

## Operación segura

- Usa un cliente **confidencial** en NeoID cuando NeoDNS tenga un secreto
  gestionable; el despliegue LAN actual usa un cliente público con PKCE
  obligatorio, sin secreto que guardar ni rotar.
- Ejecuta `NEO_DNS_ENV=production`; la validación de configuración es parte del
  control. El perfil LAN no activa esa variable porque usa el cliente público.
- Rota `sessions.key` solo con un despliegue que acepte cerrar todas las
  sesiones.
- Restringe el acceso a PostgreSQL y haz copias cifradas.
- No expongas `/metrics` ni la base de datos en el proxy.
- Revisa `audit_events` y los logs de NeoID ante actividad anómala.

## Reportar una vulnerabilidad

No abras una issue pública para una vulnerabilidad explotable. Sigue
[SECURITY.md](../SECURITY.md).
