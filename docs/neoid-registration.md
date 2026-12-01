# Registro en NeoID

NeoDNS 0.1 no modifica NeoID. El alta de la aplicación, los permisos, los roles
y el cliente OAuth se hace en NeoID siguiendo su consola y su documentación. El
diseño de referencia vive en `NeoID/docs/applications/neodns.md`.

## Valores de la aplicación

| Campo | Valor |
|---|---|
| `slug` | `neodns` (inmutable) |
| `name` | `NeoDNS` |
| `organization` | `homelab` |
| `access_policy` | `roles` |
| `client_type` | `public` + PKCE |
| `client_id` | `neodns` |
| `redirect_uri` | `https://10.0.1.10:8444/v1/auth/callback` y `https://neodns.home.arpa:8444/v1/auth/callback` |
| `post_logout_redirect_uri` | `https://10.0.1.10:8444/` y `https://neodns.home.arpa:8444/` |

En desarrollo, usa `http://localhost:8081/v1/auth/callback` y
`http://localhost:8081/` y arranca NeoID con un issuer HTTP local. No se admiten
comodines ni coincidencias parciales.

El despliegue LAN usa un cliente **público con PKCE obligatorio**: NeoDNS no
guarda ningún secreto y el token endpoint acepta `client_id` sin secreto. Un
cliente confidencial puede sustituirlo más adelante sin cambiar permisos.

## Scopes

El cliente debe permitir exactamente los scopes que solicita NeoDNS:

```text
openid
profile
email
offline_access
neoid.permissions
neodns.zone.read
neodns.zone.write
neodns.record.read
neodns.record.write
neodns.settings.read
neodns.settings.write
neodns.services.read
neodns.publication.read
neodns.publication.retry
neodns.admin
```

`neoid.permissions` es obligatorio: sin él, NeoID no incluye el claim
`permissions` y la consola no habilita ninguna operación.

## Permisos de aplicación

| Permiso | Descripción |
|---|---|
| `neodns.zone.read` | Listar y consultar zonas |
| `neodns.zone.write` | Crear, actualizar y eliminar zonas |
| `neodns.record.read` | Listar y consultar registros |
| `neodns.record.write` | Crear, actualizar y eliminar registros |
| `neodns.settings.read` | Consultar configuración y auditoría |
| `neodns.settings.write` | Modificar configuración |
| `neodns.services.read` | Abrir la pestaña Servicios y su estado básico |
| `neodns.publication.read` | Ver publicación, drift, agente y estado por zona |
| `neodns.publication.retry` | Forzar la reaplicación del snapshot |
| `neodns.admin` | Administración avanzada |

## Roles de la organización

| Rol | Permisos |
|---|---|
| `neodns-viewer` | `zone.read`, `record.read`, `settings.read`, `services.read`, `publication.read` |
| `neodns-editor` | viewer + `zone.write`, `record.write` |
| `neodns-admin` | editor + `settings.write`, `publication.retry`, `admin` |

Con `access_policy = roles`, solo un miembro con al menos uno de estos roles
puede completar la autorización. Asigna los roles desde la consola de NeoID.

## Verificación

1. `GET https://<neoid>/.well-known/openid-configuration` responde.
2. El cliente `neodns` existe, está activo y es público con PKCE.
3. La redirect URI coincide carácter a carácter con `oidc.redirect_uri`.
4. Los scopes del cliente incluyen `neoid.permissions` y todos los `neodns.*`
   que aparecen en `neodns.toml`.
5. Un usuario con `neodns-viewer` completa el login y solo ve lectura.
6. Un usuario sin rol `neodns-*` recibe `access_denied` de NeoID.
7. El access token contiene `aud: neodns`, `org: homelab` y `permissions`.
8. UserInfo responde con `sub`, `org`, `org_id` y `permissions`.

En el despliegue LAN actual de NeoID: aplicación `neodns`, cliente `neodns`,
roles `neodns-viewer/editor/admin` y `neodns-admin` asignado a los propietarios
existentes. La consola se abre en `https://10.0.1.10:8444` (IP) o
`https://neodns.home.arpa:8444` si el DNS interno publica el nombre.

## Rotación del secreto

1. Genera un secreto nuevo en NeoID para el cliente.
2. Actualiza `deploy/secrets/oidc_client_secret` o `NEO_DNS_OIDC_CLIENT_SECRET_FILE`.
3. Reinicia NeoDNS.
4. Revoca el secreto anterior en NeoID.

Las sesiones existentes siguen siendo válidas hasta su caducidad o hasta que
falle la renovación con el secreto anterior.
