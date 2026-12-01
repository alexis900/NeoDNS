# BIND en producción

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
- El agente valida cada zona con `named-checkzone`, valida `options.conf` con
  `named-checkconf`, recarga con `rndc reload <zona>` y confirma el serial con
  `rndc zonestatus` antes de reportar `applied`.
- La publicación se guarda por `(engine, zone_id)`; el historial está en
  `dns_publication_events`.

## Requisitos

- Host dedicado o VM con Debian trixie.
- BIND 9.20 o superior (`bind9`, `bind9-utils`), escuchando en `:53`.
- Un usuario sin privilegios para el agente (UID `65532` o equivalente).
- Acceso de red del agente a NeoDNS por HTTPS.
- Token de servicio (`snapshot_token`) y clave `rndc.key` compartida.
- Zonas servidas desde un directorio escribible por el agente y legible por
  BIND (por ejemplo `/srv/neodns/zones`).

## 1. Preparar BIND

`/etc/bind/named.conf.local`:

```bind
include "/srv/neodns/zones/zones.conf";
```

`/etc/bind/named.conf.options` (mínimo). El agente genera `options.conf`; no
dupliques `recursion`, `dnssec-validation`, `forwarders`, `listen-on` ni
`allow-transfer` en el bloque principal:

```bind
options {
    directory "/var/cache/bind";
    listen-on-v6 { none; };
    allow-query { any; };
    include "/srv/neodns/zones/options.conf";
};

controls {
    inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; };
};
```

Los ajustes se editan en **Servicios → Configuración del motor DNS** y viajan en
el snapshot:

```bind
// options.conf generado por el agente
recursion no;
dnssec-validation auto;
forwarders { 8.8.8.8; };
allow-transfer { none; };
```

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
install -d -o 65532 -g 65532 -m 0755 /srv/neodns/zones/zones
: > /srv/neodns/zones/zones.conf
chown 65532:65532 /srv/neodns/zones/zones.conf
```

BIND debe poder leer los ficheros. Si BIND corre como `bind`, añade el grupo o
usa una ACL de sistema; no des permiso de escritura a BIND sobre el directorio
del agente.

## 3. Configurar el agente

`/etc/neodns/agent.toml`:

```toml
[agent]
url = "https://neodns.example"
snapshot_token_file = "/run/secrets/snapshot_token"
engine = "bind"
zones_dir = "/srv/neodns/zones"
bind_zones_dir = "/srv/neodns/zones/zones"
primary_ns = "ns1.example"
admin_email = "hostmaster.example"
rndc_binary = "/usr/sbin/rndc"
checkzone_binary = "/usr/bin/named-checkzone"
rndc_server = "127.0.0.1"
rndc_port = 953
rndc_key_file = "/run/secrets/rndc.key"
status_timeout_seconds = 10
interval_seconds = 15
once = false
```

`engine` debe coincidir con `dns.engine` de NeoDNS. `interval_seconds` controla
el heartbeat y la comprobación de snapshot.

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
| `stale` | Agente parado o sin red | Arrancar el agente y revisar conectividad |
| Sin zonas | `zones.conf` no incluido | Incluir el catálogo en `named.conf` |

Para forzar una reaplicación completa:

```bash
sudo rndc reconfig
sudo rndc reload example
```

## 8. Rotación de secretos

- **`snapshot_token`**: genera uno nuevo en NeoDNS, actualiza el secreto y
  reinicia el agente. Los dos tokens no conviven.
- **`rndc.key`**: usa `rndc-confgen` y actualiza BIND y el agente a la vez. Un
  desajuste deja las recargas sin efecto.

## 9. Producción con secundario

Cuando haya un secundario, añade `also-notify` y TSIG:

```bind
zone "example" {
    type primary;
    file "/srv/neodns/zones/zones/example.zone";
    also-notify { 10.0.1.11; };
    allow-transfer { key "transfer-key"; };
};
```

El catálogo lo genera el agente; no edites `zones.conf` a mano.

## 10. Límites conocidos

- El agente escribe ficheros y ejecuta `rndc` localmente; no hay API remota.
- No hay DNSSEC automático: si se activa, las claves y la firma quedan fuera del
  agente.
- No hay HA del propio agente: dos agentes con el mismo `engine` se pisarían el
  estado. Para HA, usa un motor por nodo o un agente activo/pasivo.
