# Roadmap

## 0.1 — Base funcional

- Login OIDC contra NeoID y sesiones de servidor.
- CRUD de zonas y registros con permisos `neodns.*`.
- Aislamiento por organización, auditoría append-only y OpenAPI.
- Consola NeoUI con ES/EN.

## 0.2 — Motor DNS

- [x] Contrato de snapshot versionado y endpoint de servicio.- [x] Puerto `DnsPublisher`, capacidades y publicador de ficheros.
- [x] Agente BIND 9: snapshot -> ficheros -> `rndc reconfig`, con servidor de
  pruebas en `:5354`.
- [x] Estado de publicación por zona y drift en la vista Servicios.
- [x] Endurecimiento del agente BIND: `named-checkzone`, verificación con
  `rndc zonestatus` y ejecución sin root.
- [x] Heartbeat, estado `stale`, historial de publicación y reintento.
- [x] Configuración del motor en el snapshot: forwarders, recursión, DNSSEC,
  escucha y transferencia, validada con `named-checkconf`.
- [x] Permisos por sección de Servicios y runbook de producción BIND.
- [ ] Adaptador de publicación para PowerDNS (API HTTP), con modo de solo lectura y
  reconciliación de zonas.
- [ ] Importación y exportación de zonas en formato BIND.
- Estado de publicación por zona: `pending`, `applied`, `failed`.
- Cadena de hashes SHA-256 de auditoría y comando `audit verify`.
- [x] Paginación y búsqueda en zonas, registros y auditoría.
- [x] Revalidación de sesión con UserInfo cada `sessions.revalidate_seconds`;
  un `401` revoca la sesión local.
- [x] Rate limiting de login y API por IP, con `429` y `Retry-After`.

## 0.3 — Operación (actual)

0.3.0 fue una release de refactorización sin cambios funcionales; las funciones
de operación de esta línea siguen pendientes.

- Métricas Prometheus y trazas OpenTelemetry.
- Rotación versionada de la clave de sesión.
- Step-up para borrados y cambios de zona.
- [x] Historial de versiones de registros con diff y restauración.
- Notificaciones de cambios por correo o webhook.

## 1.0 — Estable

- Contrato OpenAPI congelado y versionado.
- Migraciones con garantía expand/contract documentada.
- Despliegue probado en Linux con proxy TLS y copias verificadas.
- Auditoría verificable de extremo a extremo.
- Documentación de recuperación ante desastres.

## Fuera de alcance

- Ser un resolutor recursivo.
- Gestionar DNSSEC por debajo del motor DNS elegido.
- Sustituir a NeoID como proveedor de identidad.
- Almacenar contraseñas, MFA o sesiones de identidad de usuarios.
