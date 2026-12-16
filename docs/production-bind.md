# BIND en producción

Compatibilidad verificada: [bind-compatibility.md](bind-compatibility.md).

Runbook para publicar zonas de NeoDNS en un BIND 9 real. El agente de pruebas de
`deploy/bind-test/` no es un despliegue de producción: sirve para validar el
snapshot y el contrato de publicación.

## Modelo

```text
NeoDNS (snapshot firmado por ETag)
   ^  heartbeat / report
   |
neodns-bind-agent  ->  ficheros de zona  ->  rndc reload <zona>
                                              |
                                            BIND 9 (puerto 53)
```

- NeoDNS nunca habla con BIND: solo sirve `GET /v1/dns/snapshot`.
- El agente escribe una release candidata completa, valida cada zona con
  `named-checkzone`, valida el `named.conf` generado con `named-checkconf`,
  conmuta el symlink `current`, recarga con `rndc reload <zona>` y confirma el
  serial con `rndc zonestatus` antes de reportar `applied`.
- Si falla la activación, `rndc reconfig`, la recarga o la verificación, vuelve a
  la release anterior y la recarga. La release anterior no se borra hasta
  confirmar la nueva.
- La publicación se guarda por `(engine, zone_id)`; el historial está en
  `dns_publication_events`.

## Requisitos

- Host dedicado o VM con Debian trixie.
- BIND 9.20 o superior (`bind9`, `bind9-utils`), escuchando en `:53`.
- Un usuario sin privilegios para el agente (UID `65532` o equivalente).
- Acceso de red del agente a NeoDNS por HTTPS.
- Token de servicio (`snapshot_token`) y clave `rndc.key` compartida.
- Par de claves Ed25519 para firmar manifiestos: privada en `/etc/neodns/manifest.key`
  (`0600`, fuera de `zones_dir`) y pública en `/etc/neodns/manifest.pub` (`0644`).
- Zonas servidas desde un directorio escribible por el agente y legible por
  BIND (por ejemplo `/srv/neodns/zones`).

## 1. Preparar BIND

`/etc/bind/named.conf.local` solo incluye el conmutador. El agente genera el
único bloque `options` y todas las zonas en `current.conf`; no declares otro
bloque `options` en la configuración principal:

```bind
include "/srv/neodns/zones/current.conf";

controls {
    inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; };
};
```

El agente genera algo equivalente a:

```bind
// current.conf generado por el agente
options {
    directory "/var/cache/bind";
    listen-on-v6 { none; };
    allow-query { any; };
    recursion no;
    dnssec-validation auto;
    forwarders { 8.8.8.8; };
    allow-transfer { none; };
};
zone "example" { type primary; file "/srv/neodns/zones/releases/<release>/zones/example.zone"; };
```

`bind_directory` sigue siendo local del agente. `allow-query`, `listen-on-v6` y
el puerto se editan en **Servicios → Configuración del motor DNS** y viajan en
el snapshot. En una instalación existente, `allow_query` y `listen_on_v6` de
`agent.toml` siguen mandando hasta el primer guardado en la consola; después el
snapshot manda y `agent.toml` solo es fallback para snapshots anteriores a 0.6.
Los ajustes de forwarders, recursión, DNSSEC y transferencia se editan en la
misma tarjeta. Cada guardado deja una revisión inmutable; desde **Servicios →
Historial de configuración** puedes ver el diff y restaurar una revisión, lo que
crea una revisión nueva y se publica en el siguiente ciclo del agente.

El agente anuncia en cada heartbeat su versión, la versión del esquema de
configuración y las secciones de opciones que soporta. La consola usa esa
información para mostrar las capacidades y desactivar el formulario si el
agente es incompatible; sin agente se usa la matriz mínima estática.

El SOA y los NS de cada zona salen de sus campos propios si están definidos; si
están vacíos el agente usa `primary_ns`, `admin_email` y el NS de instalación de
`agent.toml`, manteniendo el comportamiento anterior. Los cambios de estos
campos se publican en el siguiente ciclo y quedan en el historial de
configuración de la zona.

`current.conf` es un symlink fijo a `current/named.conf`; la activación conmuta
solo `current`. No edites ni enlaces manualmente `zones.conf` u `options.conf`:
pertenecen al diseño anterior.

Con `recursion yes` y `forwarders`, BIND actúa como resolver; un servidor
autoritativo puro debe mantener `recursion no` y `forwarders` vacío.

La clave `rndc.key` debe ser la misma que monta el agente. No la commitees.

Verifica la configuración antes de arrancar:

```bash
named-checkconf /etc/bind/named.conf
```

BIND exige que el NS de cada zona tenga un A/AAAA resoluble. Si la zona usa un
NS fuera de la zona (`ns1.test.example`), ese nombre debe existir en su propia
zona o en la recursión del resolvedor del cliente.

## 2. Preparar el directorio de zonas

```bash
install -d -o 65532 -g 65532 -m 0755 /srv/neodns/zones
install -d -o 65532 -g 65532 -m 0755 /srv/neodns/zones/releases
```

El agente crea `releases/<versión>-<uuid>/` (modo `0755`), los ficheros de zona y
`named.conf` (`0644`), el symlink `current` y `current.conf`, y el bloqueo
`.publish.lock` (`0600`). BIND debe poder leer ficheros y directorios. Si BIND
corre como `bind`, añade el grupo o usa una ACL de sistema; no des permiso de
escritura a BIND sobre el directorio del agente. `releases/` y `current` deben
estar en el mismo filesystem: el cambio de symlink es un `rename(2)` atómico solo
dentro del mismo directorio.

## 3. Configurar el agente

`/etc/neodns/agent.toml`:

```toml
[agent]
url = "https://neodns.example"
snapshot_token_file = "/run/secrets/snapshot_token"
engine = "bind"
zones_dir = "/srv/neodns/zones"
bind_zones_dir = "/srv/neodns/zones"
bind_directory = "/var/cache/bind"
# Fallback for pre-0.6 snapshots; the console settings take precedence.
listen_on_v6 = false
allow_query = ["any"]
primary_ns = "ns1.example"
admin_email = "hostmaster.example"
rndc_binary = "/usr/sbin/rndc"
checkzone_binary = "/usr/bin/named-checkzone"
rndc_server = "127.0.0.1"
rndc_port = 953
rndc_key_file = "/run/secrets/rndc.key"
manifest_key_file = "/etc/neodns/manifest.key"
state_anchor_file = "/var/lib/neodns/state.anchor"
manifest_public_key_file = "/etc/neodns/manifest.pub"
status_timeout_seconds = 10
interval_seconds = 15
once = false
# rndc = serial + loaded file + manifest hashes.
# axfr = additionally compares the records BIND serves.
content_verification = "rndc"
dig_binary = "/usr/bin/dig"
dns_server = "127.0.0.1"
dns_port = 53
```

`engine` debe coincidir con `dns.engine` de NeoDNS. `interval_seconds` controla
el heartbeat y la comprobación de snapshot.

Genera el par de claves una vez, antes del primer arranque:

```bash
install -d -m 0755 /etc/neodns
sudo -u '#65532' /usr/local/bin/neodns-bind-agent keygen \
  --private /etc/neodns/manifest.key \
  --public /etc/neodns/manifest.pub
chmod 600 /etc/neodns/manifest.key
```

El ancla `state_anchor_file` debe vivir fuera de `zones_dir` y conservarse en un
backup distinto del almacén: registra la última release confirmada y permite
detectar la restauración completa o parcial del almacén. Si se restaura también
el ancla, la protección desaparece; en ese caso hace falta un ancla externa al
host.

La clave privada nunca debe estar dentro de `zones_dir` ni en el volumen que
BIND puede leer. La firma cubre versión, seriales, hashes y rutas; modificar el
manifiesto invalida la release aunque se recalculen los SHA-256.

Rotación de claves: el comando `rotate-manifest` re-firma una release desde la
clave pública anterior a la nueva, después de verificar la firma antigua y todos
los hashes. Es idempotente y deja `rotations` en el manifiesto firmado:

```bash
sudo -u '#65532' /usr/local/bin/neodns-bind-agent rotate-manifest \
  --release /srv/neodns/zones/releases/<release> \
  --old-public-key /etc/neodns/manifest.pub \
  --new-key /etc/neodns/manifest-new.key \
  --at 2026-12-02T00:00:00Z
```

Migra los marcadores legacy de cada release antes de rotar; la rotación solo
reemite marcadores firmados válidos. Repite por release antes de cambiar la
configuración del agente. El agente lee la clave de confianza al arrancar: tras
rotar, envía `SIGHUP`; el agente sale con éxito y el supervisor lo reinicia con
la clave nueva. Sin la clave pública anterior no se puede
autenticar el historial; en ese caso republica con la clave nueva. Una clave
pública distinta a la privada impide arrancar el agente.

Con `content_verification = "axfr"` el agente ejecuta un AXFR de cada zona y
compara los registros servidos con el snapshot. Requiere que `allow-transfer`
incluya la dirección del agente; en **Servicios → Configuración del motor DNS**
pon solo esa red o IP, nunca `any`, y mantén `allow-query` según tu política. Si
la comparación falla, la release no se confirma y se revierte. Este modo consume
un AXFR por publicación, zona y arranque/reconciliación; es el que detecta
cambios hechos directamente en los ficheros de BIND sin pasar por el agente. Un
ciclo sin snapshot nuevo (304) no repite el AXFR.

## 4. Primer arranque

```bash
sudo -u '#65532' /usr/local/bin/neodns-bind-agent
```

Comprueba en los logs:

```text
snapshot applied and verified version=... zones=... records=...
```

Y en NeoDNS:

```sql
SELECT engine, state, version, applied_at, error FROM dns_publications;
SELECT engine, agent_version, last_seen_at FROM dns_agents;
```

La consola **Servicios** debe mostrar el agente con latido y `applied`.

## 5. Verificación funcional

```bash
dig @192.0.2.53 example SOA +short
dig @192.0.2.53 www.example A +short
dig @192.0.2.53 example MX +short
dig @192.0.2.53 noexiste.example A
rndc zonestatus example
```

El serial de `zonestatus` debe coincidir con el de `dig SOA`.

## 6. Operación

- **Añadir un registro**: NeoDNS cambia el snapshot; el agente lo detecta en el
  siguiente ciclo, valida, recarga y verifica. La consola muestra `applied`.
- **Reintentar**: el botón **Reintentar publicación** pide al agente que ignore
  su ETag. Útil si se perdió un ciclo.
- **Sin latido**: si no hay heartbeat en `dns.agent_stale_seconds` (120 s por
  defecto), la consola marca el agente como `stale`.
- **Error**: la zona queda `failed` con el detalle de `named-checkzone`,
  `rndc reload` o `rndc zonestatus`.

## 7. Fallos y recuperación

| Síntoma | Causa probable | Acción |
| --- | --- | --- |
| `failed` con `exit status: 1` | `named-checkzone` rechaza la zona | Revisar el registro en NeoDNS |
| `failed` con `rndc reload failed` | BIND caído o clave inválida | Comprobar `rndc status` y `rndc.key` |
| `failed` con `expected serial ... got ...` | BIND no cargó la zona | Revisar logs de BIND y permisos del fichero |
| `failed` con `rollback: previous release restored` | La nueva release no fue aceptada | Corregir la zona; BIND sigue en la versión anterior |
| `failed` con `rollback failed` | No se pudo restaurar la versión anterior | Revisar `current`, `releases/` y permisos; el candidato estaba validado |
| `stale` | Agente parado o sin red | Arrancar el agente y revisar conectividad |
| Sin zonas | `current.conf` no incluido | Incluir `/srv/neodns/zones/current.conf` en `named.conf` |

Para inspeccionar la versión activa:

```bash
readlink -f /srv/neodns/zones/current
cat /srv/neodns/zones/current/manifest.json
```

Para forzar una reaplicación completa, pide **Reintentar publicación** en NeoDNS
o reinicia el agente; no borres `current` ni `releases/` a mano. Si el agente
detecta un `current` roto, lo repara desde la release confirmada más reciente.

## 8. Rotación de secretos

- **`snapshot_token`**: genera uno nuevo en NeoDNS, actualiza el secreto y
  reinicia el agente. Los dos tokens no conviven.
- **`rndc.key`**: usa `rndc-confgen` y actualiza BIND y el agente a la vez. Un
  desajuste deja las recargas sin efecto.

## 9. Producción con secundario

Cuando haya un secundario, añade `also-notify` y TSIG:

Si el secundario lo mantiene otro BIND distinto del que incluye `current.conf`,
puede usar la ruta estable del symlink (el agente no genera esta estrofa):

```bind
zone "example" {
    type primary;
    file "/srv/neodns/zones/current/zones/example.zone";
    also-notify { 10.0.1.11; };
    allow-transfer { key "transfer-key"; };
};
```

No añadas esta estrofa al mismo `named.conf` que incluye `current.conf`: la zona
ya está declarada allí y BIND la rechazaría por duplicada. El catálogo y las
rutas de las zonas los genera el agente en `current.conf`; no edites
`zones.conf` ni `current.conf` a mano.

## 10. Límites conocidos

- El agente escribe ficheros y ejecuta `rndc` localmente; no hay API remota.
- La atomicidad depende del filesystem: releases y `current` deben compartir
  directorio y filesystem. La durabilidad ante corte de energía depende de
  `fsync` del sistema de archivos.
- La primera publicación no tiene versión anterior: si BIND rechaza la recarga,
  el agente deja el candidato validado en disco y reporta el fallo.
- Los ficheros de release antiguos se podan tras confirmar; se conservan la
  activa y las confirmadas más recientes. No borres `releases/` durante una
  publicación.
- No hay DNSSEC automático: si se activa, las claves y la firma quedan fuera del
  agente.
- No hay HA del propio agente: el `flock` evita publicaciones simultáneas en el
  mismo volumen, pero dos agentes en hosts distintos con volúmenes separados no
  coordinan entre sí. Para HA, usa un agente activo/pasivo o un motor por nodo.
- El almacén de publicación debe estar en un filesystem local: el agente rechaza
  NFS, CIFS/SMB, AFS, 9P y FUSE porque `flock` no es coherente entre hosts. No
  hay un escape hatch: compartir el volumen por red exige un lock distribuido,
  que no forma parte de esta versión.
- Una escritura manual en `releases/` o `current` no toma `.publish.lock`. Los
  hashes y la firma del manifiesto la detectan al recuperar; con
  `content_verification = "axfr"` también se detecta el contenido que BIND sirve.
- Las releases creadas antes de configurar la firma no se recuperan ni se
  confirman. Migra solo con un digest del manifiesto obtenido fuera del almacén
  (copia de seguridad, auditoría o registro del servidor):

  ```bash
  sha256sum /ruta/confiable/manifest.json
  sudo -u '#65532' /usr/local/bin/neodns-bind-agent migrate-manifest \
    --release /srv/neodns/zones/releases/<release> \
    --expected-sha256 <sha256> \
    --sequence <secuencia> \
    --key /etc/neodns/manifest.key
  ```

  El comando toma el lock de publicación: detén el agente o espera a que no
  esté publicando. Valida hashes, escribe la secuencia, firma, deja
  `migration.from_sha256` en el manifiesto y es idempotente. Si no hay un digest
  confiable, descarta el almacén y republica: la firma no puede autenticar
  retroactivamente datos sin ancla.
- Los marcadores de versiones anteriores a 0.2.9 son texto plano y no se
  aceptan. Detén el agente y migra cada marcador explícitamente; sin esto la
  release no se considera verificada ni confirmada:

  ```bash
  sudo -u '#65532' /usr/local/bin/neodns-bind-agent migrate-marker \
    --release /srv/neodns/zones/releases/<release> \
    --marker confirmed \
    --key /etc/neodns/manifest.key
  ```

  Repite para `verified` si existía y para todas las releases retenidas que
  quieras conservar como objetivo de rollback. Hazlo antes de arrancar el
  agente: sin marcadores firmados, la primera publicación tras la actualización
  no tendrá release anterior y perderá el rollback de esa release. La operación
  es idempotente y exige el manifiesto firmado y todos los hashes válidos.
- El rollback manual se ejecuta con `rollback-to`; requiere detener el agente,
  lee la snapshot guardada de la release origen y la publica por el flujo normal
  (validación BIND, activación, recarga, verificación y confirmación). Crea una
  release nueva con secuencia nueva y no modifica la histórica. Solo funciona
  con releases creadas desde 0.2.14, que incluyen `snapshot.json`.

  ```bash
  sudo -u '#65532' /usr/local/bin/neodns-bind-agent rollback-to \
    --release /srv/neodns/zones/releases/<release>
  ```

- Una release activada sin `sequence` o con una secuencia fuera del manifiesto
  firmado es inválida. No edites `sequence` a mano; la siguiente operación de
  publicación debe crear una release nueva.
