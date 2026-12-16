# Compatibilidad con BIND 9

Este documento registra solo versiones y capacidades **verificadas**. Una
versión o capacidad no listada no se considera soportada todavía.

## Matriz de versiones

| Versión de BIND | Origen | Estado | Evidencia |
|---|---|---|---|
| 9.18.49 | Debian bookworm (`bind9` 9.18.49) | **Verificada** | Job `bind` de CI: `named-checkconf`, `named-checkzone`, arranque de `named` y consulta real |
| 9.20.30 | Debian trixie (`bind9` 9.20.30) | **Verificada** | Job `bind` de CI: `named-checkconf`, `named-checkzone`, arranque de `named` y consulta real |
| 9.22.x | Rama actual | No verificada | No hay paquete/imagen estable en Debian/Fedora/Arch en la fecha de revisión; no se declara soportada |

El job `bind` de `.github/workflows/ci.yml` construye
`crates/neodns-dns/examples/bind_fixture.rs`, ejecuta el ejemplo y valida el
`named.conf` y la zona generados dentro de contenedores Debian bookworm (BIND
9.18) y Debian trixie (BIND 9.20). Además arranca `named`, consulta
`www.example.arpa` en el puerto 5353 con `dig` y exige la respuesta
`192.0.2.10`. Si el render cambia y rompe `named-checkconf`, `named-checkzone` o
la carga real, el job falla.

## Capacidades verificadas

- `options`: `directory`, `port`, `listen-on`, `listen-on-v6`, `allow-query`,
  `recursion`, `dnssec-validation`, `forwarders`, `allow-transfer`.
- Zonas primarias con SOA/NS por zona, herencia de valores de instalación y
  registros A, AAAA, CAA, CNAME, DS, MX, NS, PTR, SRV, SSHFP, TLSA y TXT.
- Avisos de glue y delegación (no bloqueantes) en API y preview.

## Escenarios pendientes de #71

Las pruebas de integración de **secundarias/forward/stub/hint, TSIG, vistas,
DNSSEC de firma, transferencias y reinicio real del agente** dependen de las
capacidades de las líneas 0.7–0.9 (#58, #61, #62, #63, etc.). No forman parte
de 0.6 ni se han implementado todavía; no se declaran soportadas y se añadirán
a esta matriz y al job de CI cuando existan esas capacidades.

La actualización desde 0.5.0 está cubierta por la prueba de integración
`crates/neodns-api/tests/upgrade.rs`: crea una base temporal con las
migraciones 0001–0016, inserta datos 0.5.0, aplica 0017–0020 (incluida la
migración 0019/0020 del bloque 0.6) y comprueba que los datos antiguos siguen
siendo legibles y que el historial nuevo funciona.

## Pruebas sin BIND

`crates/neodns-core/tests/validation_fuzz.rs` ejecuta un corpus determinista de
nombres y rdata hostiles para comprobar que la validación nunca entra en pánico
y rechaza inyecciones o valores inválidos. Es una prueba de regresión rápida,
no sustituye la validación con BIND real.

## Verificación local

```bash
cargo run -q -p neodns-dns --example bind_fixture -- /tmp/neodns-bind-fixture
docker run --rm -v /tmp/neodns-bind-fixture:/work:ro debian:trixie sh -c '
  set -eu
  apt-get update >/dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    bind9 bind9-utils bind9-dnsutils >/dev/null
  mkdir -p /tmp/bind /run/named
  named-checkconf /work/named.conf
  named-checkzone example.arpa /work/releases/fixture/zones/example.arpa.zone
  named -g -c /work/named.conf >/tmp/named.log 2>&1 &
  pid=$!
  for i in $(seq 1 20); do
    answer=$(dig +time=1 +tries=1 @127.0.0.1 -p 5353 www.example.arpa A +short 2>/dev/null || true)
    [ "$answer" = "192.0.2.10" ] && break
    sleep 0.5
  done
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  test "$answer" = "192.0.2.10"
'
```
