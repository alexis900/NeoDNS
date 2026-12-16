# Operación

## Requisitos

- PostgreSQL 17 con una base y un rol dedicados.
- El binario `neodns-server` y la consola compilada (`web/dist`).
- Un cliente OIDC confidencial registrado en NeoID.
- Un proxy TLS delante de la consola y de la API.

## Instalación

```bash
cp neodns.toml.example neodns.toml
mkdir -p deploy/secrets && chmod 700 deploy/secrets
cargo run -q -p neodns-server -- keygen > deploy/secrets/session_key
printf '%s\n' '<secreto-del-cliente-neodns>' > deploy/secrets/oidc_client_secret
chmod 600 deploy/secrets/*
cargo run -p neodns-server -- migrate
cargo run -p neodns-server -- serve
```

La consola se compila aparte:

```bash
git submodule update --init --recursive
npx pnpm@11.25.0 --dir web install --frozen-lockfile
npx pnpm@11.25.0 --dir web build
```

Sirve `web/dist` con el proxy y envía `/v1/*` y `/healthz` al proceso NeoDNS.
No publiques PostgreSQL ni el puerto interno del binario.

## Docker Compose

### Despliegue LAN actual (IP)

```bash
cd <repo>
mkdir -p deploy/secrets deploy/tls && chmod 700 deploy/secrets
cargo run -q -p neodns-server -- keygen > deploy/secrets/session_key
openssl rand -hex 24 > deploy/secrets/database_password
printf 'postgres://neodns:%s@db:5432/neodns\n' \
  "$(cat deploy/secrets/database_password)" > deploy/secrets/database_url
chmod 644 deploy/secrets/*   # bind mount: el contenedor no-root debe leerlos; el directorio es 0700
cp deploy/neodns.lan.toml.example deploy/neodns.lan.toml
cp deploy/compose.lan.yaml.example deploy/compose.lan.yaml
cp deploy/Caddyfile.lan.example deploy/Caddyfile.lan
printf 'NEO_DNS_BIND_ADDRESS=%s\nNEO_DNS_CA_CERT=%s\n' \
  '<tu-ip>' '/ruta/a/tu-ca.crt' > deploy/.env
# edita neodns.lan.toml, compose.lan.yaml y Caddyfile.lan con tus valores
cp /ruta/a/neodns.example.fullchain.crt \
  deploy/tls/neodns.example.crt
cp /ruta/a/neodns.example.key \
  deploy/tls/neodns.example.key
chmod 600 deploy/tls/neodns.example.key
docker compose -f deploy/compose.lan.yaml build
docker compose -f deploy/compose.lan.yaml up -d db
docker compose -f deploy/compose.lan.yaml run --rm neodns migrate
docker compose -f deploy/compose.lan.yaml up -d neodns caddy
```

La URL es `https://neodns.example:8444`. El navegador debe confiar en la CA interna.
`deploy/neodns.lan.toml` (copia de `neodns.lan.toml.example`) fija el issuer `https://neodns.example` y la redirect URI
`https://neodns.example:8444/v1/auth/callback`. El contenedor confía en la CA interna
mediante `SSL_CERT_FILE=/run/ca/myhomeca.crt`.

### Despliegue con secretos de producción

```bash
mkdir -p deploy/secrets
chmod 700 deploy/secrets
cargo run -q -p neodns-server -- keygen > deploy/secrets/session_key
openssl rand -base64 32 > deploy/secrets/oidc_client_secret   # sustitúyelo por el secreto real de NeoID
printf '%s\n' 'postgres://neodns:CHANGE-ME@db:5432/neodns' > deploy/secrets/database_url
chmod 600 deploy/secrets/*
VITE_BASE=/ npx pnpm@11.25.0 --dir web build
docker compose -f deploy/compose.yaml up -d --build
docker compose -f deploy/compose.yaml ps
```

- `deploy/secrets/session_key` y `deploy/secrets/oidc_client_secret` se montan
  como secretos; nunca se copian a la imagen.
- `deploy/compose.yaml` usa `NEO_DNS_ENV=production`; ajusta el issuer, la URL
  pública y las redirect URIs antes de arrancar.
- Caddy sirve `web/dist` y proxyfica `/v1/*`.

## Migraciones

- Las migraciones son forward-only y van embebidas en el binario.
- El servidor **no** migra al arrancar. `serve` comprueba la versión aplicada y
  falla con un mensaje claro si falta una migración.
- Antes de actualizar: copia de seguridad, `neodns-server migrate`, luego
  reinicia.
- No mantengas instancias antiguas y nuevas en paralelo durante la migración
  `0008`: las antiguas usan `refresh_requested_at` y las nuevas la secuencia
  `refresh_request_seq`. Para el despliegue, para las instancias antiguas,
  migra y arranca las nuevas.
- El refresh es *at-least-once*: el servidor devuelve una secuencia y el agente
  la confirma con `ack_refresh_seq` tras reaplicar. Si se pierde la respuesta o
  el agente cae antes del ACK, la misma solicitud se vuelve a entregar; reaplicar
  es idempotente.
- Un cambio destructivo se hace en dos releases (expand/contract).

## Copias de seguridad

Copia la base completa; incluye `zones`, `records`, `auth_sessions`,
`login_requests` y `audit_events`.

```bash
pg_dump --format=custom --file=neodns-$(date +%F).dump "$NEO_DNS_DATABASE_URL"
pg_restore --clean --if-exists --dbname="$NEO_DNS_DATABASE_URL" neodns-YYYY-MM-DD.dump
```

La clave de sesión no está en la base de datos. Si se pierde, las sesiones
existentes dejan de descifrarse y los usuarios deben volver a iniciar sesión.
Guárdala en el gestor de secretos, no junto al dump.

## Limpieza

```bash
cargo run -p neodns-server -- cleanup
```

Purga `login_requests` caducados y sesiones caducadas o revocadas con más de
7 días. No purga auditoría. Programar a diario.

## Auditoría

```bash
cargo run -p neodns-server -- audit verify
# audit chain valid: N events
```

Recorre `audit_events` en orden, recalcula cada hash y comprueba la cabecera.
Sale con código distinto de cero si detecta una fila alterada, borrada o
reordenada. `migrate` rellena la cadena de una instalación anterior solo la
primera vez; después no la reescribe. Si `audit verify` falla, no ejecutes
`migrate` esperando repararlo: investiga la fila indicada y restaura desde una
copia verificada.

## Publicación DNS

### Vista Servicios

La consola muestra `Servicios` con `neodns.services.read`. Cada sección tiene su
propio permiso: `neodns.publication.read` (publicación y zonas),
`neodns.publication.retry` (reintento) y `neodns.settings.read/write`
(configuración del motor). `neodns.admin` no es necesario para ver la pestaña.

- Versión y contenido del snapshot.
- Endpoint `/v1/dns/snapshot`.
- Estado del token de servicio.
- Dirección del BIND de pruebas y si el puerto es accesible.
- Botón **Actualizar estado**.

El agente reporta en `POST /v1/dns/publications`; la vista muestra la versión
aplicada, si hay drift, zonas aplicadas/con error, el último error y el estado por
zona. También muestra el último latido del agente y permite **Reintentar
publicación** (`POST /v1/dns/publications/retry`), que fuerza al agente a ignorar
su ETag. No arranca ni para contenedores; eso queda fuera de la API de NeoDNS a
propósito.

### Configuración del motor

La configuración del motor es de instalación: solo la organización de control
puede leerla o cambiarla, y el reintento de publicación también está reservado a
ella. Se identifica por `control.organization_id`; `oidc.organization` solo
restringe el login y no concede administración. Sin `control.organization_id`,
las operaciones globales responden `403`. La vista Servicios, en cambio, muestra
solo las zonas y publicaciones de la organización de la sesión.

La tarjeta **Configuración del motor DNS** publica estos ajustes en el snapshot:

- **Forwarders**: IP o `IP:puerto`, separados por comas. Por defecto, vacío.
- **Recursión**: por defecto, desactivada.
- **Validación DNSSEC**: activa por defecto.
- **Direcciones de escucha**: vacío usa el valor por defecto del motor.
- **ACL de consulta**: IP, CIDR o palabras clave (`any`, `localhost`, `none`);
  vacío deniega todas.
- **Escuchar en IPv6**: desactivado por defecto.
- **Puerto**: puerto UDP/TCP del motor; 53 por defecto.
- **Transferencia de zona**: IP o CIDR; vacío deniega todas.

En una instalación existente, `allow_query` y `listen_on_v6` de `agent.toml`
siguen mandando hasta que se guarde la configuración desde la consola. A partir
de ese guardado, el snapshot es la fuente de verdad y el agente solo usa
`agent.toml` como fallback para snapshots anteriores a 0.6.

Cada guardado crea una revisión inmutable en `dns_settings_revisions`. La
tarjeta **Historial de configuración** permite ver el diff contra la
configuración actual y restaurar una revisión; restaurar crea una revisión
nueva y no reescribe las anteriores. Solo la organización de control puede
listar, leer o restaurar este historial.

La tarjeta muestra también las **capacidades** reportadas por el agente:
versión de BIND, versión del esquema de configuración y secciones soportadas
(`options`, `security`, `logging`, `statistics`, `dnssec`, `views`). Si no hay
agente se usa la matriz estática mínima. Si el agente declara un esquema
incompatible, el formulario y las acciones de guardado/preview se desactivan
hasta actualizar el agente. Las opciones estructuradas viven en
`bind_options`; la API rechaza claves y secciones desconocidas.

En el editor de zona se configuran, por zona, el **NS primario**, el **RNAME**
del SOA, la **lista de NS del ápice**, los temporizadores del SOA y el
**minimum** (TTL negativo). Si un campo se deja vacío hereda el valor de
instalación del agente. Los avisos de glue y delegación (NS internos sin A/AAAA,
NS externos, duplicados, CNAME en el ápice y DS sin delegación) no bloquean el
guardado ni el preview; se muestran en el diálogo y en el preview.
`named-checkzone` sigue siendo la validación final y puede rechazar la
publicación si falta glue obligatorio. El **Historial de
configuración de la zona** guarda cada cambio con diff y permite restaurar una
revisión creando una nueva e incrementando el serial.

El agente escribe el bloque `options` y todas las zonas en un único
`current.conf` versionado y lo valida con `named-checkconf` antes de activarlo.
BIND solo incluye el conmutador:

```bind
options {
    directory "/var/cache/bind";
};

include "/zones/current.conf";
```

No incluyas `zones.conf` ni `options.conf` por separado: son restos del diseño
anterior y romperían la activación conjunta.

Configura la dirección del motor:

```toml
[dns]
bind_address = "192.0.2.53:5354"
```

Configura un token de servicio en `neodns.toml`:

```toml
[dns]
snapshot_token_file = "/run/secrets/snapshot_token"
```

El DNS de pruebas consume el snapshot:

```bash
curl -fsS -H "Authorization: Bearer $(cat /run/secrets/snapshot_token)" \
  https://neodns.example:8444/v1/dns/snapshot
```

- `200` devuelve el snapshot y su `ETag`.
- `304` con `If-None-Match` indica que no cambió.
- `401` sin token o con token incorrecto.
- `503` si no hay token configurado.

El endpoint es de instalación completa e incluye todas las organizaciones. No lo
publiques en Internet ni lo expongas a través de un proxy sin autenticación.

`neodns-dns` incluye `FilePublisher`, que publica releases completas e inmutables
(`releases/<versión>-<uuid>/`) y conmuta el symlink `current`. El agente añade
`named.conf` al candidato, lo valida, activa y confirma; si algo falla restaura
la release anterior.

### Tipos de registro

El catálogo de tipos está definido en el código y se expone en
`GET /v1/record-types`. La tabla `record_type_settings` solo contiene overrides.

Activar o desactivar requiere `neodns.admin` y pertenecer a la organización de
control (`control.organization_id`):

```bash
# Ocultar CAA en la consola y rechazar nuevas creaciones.
curl -X PUT https://neodns.example/v1/record-types/CAA \
  -H "Cookie: neodns_session=..." \
  -H "X-CSRF-Token: ..." \
  -H "Content-Type: application/json" \
  -d '{"enabled":false}'

# Volver a mostrarlo.
curl -X PUT https://neodns.example/v1/record-types/CAA \
  -H "Cookie: neodns_session=..." \
  -H "X-CSRF-Token: ..." \
  -H "Content-Type: application/json" \
  -d '{"enabled":true}'
```

`GET /v1/record-types?include_disabled=true` lista también los desactivados y
exige el mismo permiso y organización de control. El orden del selector se puede
ajustar con SQL (`UPDATE record_type_settings SET sort_order = 5 WHERE code =
'AAAA'`). No se pueden añadir tipos nuevos solo con SQL: su validación y
renderizado deben existir en `neodns-core` y `neodns-dns`.

### BIND de pruebas

`deploy/bind-test/` levanta BIND 9 y el agente:

```bash
cd deploy/bind-test
cp agent.toml.example agent.toml   # adapta url y rutas
docker compose up -d --build
docker compose ps
dig @192.0.2.53 -p 5354 test.example SOA +short
dig @192.0.2.53 -p 5354 www.test.example A +short
```

- DNS en `192.0.2.53:5354` (5353 está ocupado por mDNS).
- Zona de prueba `test.example`.
- El agente escribe una release candidata y ejecuta `rndc reconfig` +
  `rndc reload` sin shell.
- Antes de activar valida cada zona con `named-checkzone` y el `named.conf`
  completo con `named-checkconf`.
- Después comprueba el serial cargado con `rndc zonestatus`; solo entonces
  confirma la release y reporta `applied`. Si falla, restaura la anterior y
  reporta `failed` con el detalle.
- El agente corre como UID `65532`, no como root.
- Necesita una clave `rndc.key` compartida y el token de snapshot.
- BIND exige un A/AAAA para el NS de la zona; el registro `ns1` debe existir.

## Sesiones y límites

```toml
[sessions]
key_file = "deploy/secrets/session_key"
ttl_hours = 12
# UserInfo cada 30 s para detectar revocaciones en NeoID. 0 lo desactiva, pero
# producción lo rechaza.
revalidate_seconds = 30

[rate_limit]
enabled = true
login_per_minute = 20
api_per_minute = 600
# Detrás de Caddy: usa la última entrada de X-Forwarded-For. Expuesto
# directamente debe quedar en false.
trust_forwarded_for = false
```

- El limitador es una ventana fija de 60 s por IP. `/healthz` no se limita.
  Al agotar el presupuesto la API responde `429` con `Retry-After`.
- Con `trust_forwarded_for = false` detrás de un proxy todos los usuarios
  comparten la IP del proxy y el límite se vuelve global. Actívalo solo si el
  proxy está en la misma máquina o en una red de confianza y sobrescribe
  `X-Forwarded-For`.
- La revalidación consulta UserInfo sin rotar tokens. Si NeoID no responde, la
  sesión sigue viva un intervalo más y se reintenta; un `401`/`403` la revoca.
- Varias réplicas necesitan un limitador compartido: este es en proceso.

## Plano de control

```bash
# Render + diff sin publicar
curl -fsS -X POST https://neodns.example/v1/dns/preview \
  -H 'content-type: application/json' -H "x-csrf-token: $CSRF" \
  -b "neodns_session=$SESSION" \
  -d '{"settings":{"recursion":true,"forwarders":["192.0.2.53"]}}'

# Congelar y reanudar la publicación
curl -fsS -X POST https://neodns.example/v1/dns/engine/freeze \
  -H 'content-type: application/json' -H "x-csrf-token: $CSRF" \
  -b "neodns_session=$SESSION" -d '{"reason":"mantenimiento"}'
curl -fsS -X POST https://neodns.example/v1/dns/engine/resume \
  -H "x-csrf-token: $CSRF" -b "neodns_session=$SESSION"

# Preview con validación real de BIND (asíncrona)
curl -fsS -X POST https://neodns.example/v1/dns/preview \
  -H 'content-type: application/json' -H "x-csrf-token: $CSRF" \
  -b "neodns_session=$SESSION" -d '{"validate_with_agent":true}'
# respuesta: validation_command_id; consulta el resultado con:
curl -fsS https://neodns.example/v1/dns/commands/<id> \
  -b "neodns_session=$SESSION"

# Estado real del motor (uptime y último reload incluidos)
curl -fsS https://neodns.example/v1/dns/engine/status \
  -b "neodns_session=$SESSION"

# Rollback (congela primero), reload global o por zona y notify
curl -fsS -X POST https://neodns.example/v1/dns/commands \
  -H 'content-type: application/json' -H "x-csrf-token: $CSRF" \
  -b "neodns_session=$SESSION" -d '{"kind":"rollback"}'
curl -fsS -X POST https://neodns.example/v1/dns/commands \
  -H 'content-type: application/json' -H "x-csrf-token: $CSRF" \
  -b "neodns_session=$SESSION" -d '{"kind":"reload","payload":{"zone":"example.arpa"}}'
curl -fsS https://neodns.example/v1/dns/commands?limit=20 \
  -b "neodns_session=$SESSION"
```

- `freeze` detiene la entrega de snapshots con `423`; el agente mantiene la
  release activa. `resume` reanuda y el siguiente ciclo publica el estado actual.
- `rollback` sin `release` elige la release confirmada anterior; con `release`
  exige un nombre de directorio simple. Siempre congela antes para que el sync
  no deshaga la restauración.
- `reload` y `notify` se ejecutan con `rndc`; `reload` sin `zone` es global y
  con `zone` afecta solo a esa zona. El resultado queda en el historial de
  comandos y en la auditoría.
- La validación del preview ejecuta `named-checkzone` por zona y
  `named-checkconf` sobre el catálogo en un directorio temporal; no activa ni
  guarda nada.
- El agente envía versión y seriales cada `status_interval_seconds` (300 por
  defecto). Un serial servido distinto del deseado se marca `in_sync: false`.
- El historial de registros está en `GET /v1/zones/{id}/history` y la
  restauración en `POST /v1/zones/{id}/history/{revision}/restore`. Las listas
  aceptan `search`, `limit` y `offset` (máximo 200).

## Healthcheck

```bash
curl -fsS https://neodns.example/healthz
```

Devuelve `200 {"status":"ok","version":"0.5.0"}` cuando PostgreSQL responde.

## Logs

- Formato de texto con `tracing`; `RUST_LOG=neodns=info,tower_http=info`.
- Se registran errores de configuración, base de datos y OIDC.
- No se registran tokens, secretos ni cuerpos de petición.

## Problemas frecuentes

| Síntoma | Causa probable |
|---|---|
| `database is not initialized` | Falta `neodns-server migrate` |
| `database schema is outdated` | Migración nueva sin aplicar |
| `cannot discover the NeoID OpenID configuration` | Issuer incorrecto, NeoID caído o TLS no confiable |
| `invalid or expired login state` | Cookie de login caducada, reloj desfasado o callback repetido |
| `the token belongs to a different organization` | `oidc.organization_id` no coincide con el `org_id` de NeoID |
| `operation reserved for the control organization` | La sesión no pertenece a `control.organization_id` o no hay organización de control configurada |
| Bucle de login | Redirect URI distinta, cookies `Secure` en HTTP o `SameSite` bloqueado |
| `missing permission neodns.zone.write` | El rol asignado en NeoID no concede el permiso |
| La sesión caduca al instante | `sessions.key` cambió o el refresh token fue revocado |
| `429 rate limit exceeded` | Se agotó el presupuesto por IP; espera `Retry-After` o revisa `rate_limit` y `trust_forwarded_for` |
| `423 publication is frozen` | Un operador congeló el motor; revisa `GET /v1/dns/engine/status` y usa `POST /v1/dns/engine/resume` |
| `command failed` en el historial | El agente no pudo ejecutar `rollback`, `reload` o `notify`; revisa `rndc` y el resultado del comando |

## Rotación de secretos

- **Clave de sesión:** genera una nueva con `keygen`, despliega y acepta que
  todos los usuarios vuelvan a iniciar sesión.
- **Secreto OIDC:** rota en NeoID, actualiza el archivo y reinicia; revoca el
  anterior.
- **Contraseña de PostgreSQL:** cámbiala en el rol, actualiza el secreto y
  reinicia NeoDNS.

## Capacidad

La 0.2 no pagina. Para miles de registros por zona, añade paginación antes de
usarla como catálogo grande. El pool por defecto es de 10 conexiones.
