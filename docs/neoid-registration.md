# Registro en NeoID

NeoDNS 0.5 no modifica NeoID. El alta de la aplicación, los permisos, los roles
y el cliente OAuth se hace en NeoID siguiendo su consola y su documentación. El
diseño de referencia vive en `NeoID/docs/applications/neodns.md`.

## Valores de la aplicación

| Campo | Valor |
|---|---|
| `slug` | `neodns` (inmutable) |
| `name` | `NeoDNS` |
| `organization` | `homelab` |
| `access_policy` | `roles` |
| `client_type` | `confidential` (`client_secret_basic`) con PKCE `S256` |
| `client_id` | `neodns` |
| `redirect_uri` | `https://neodns.example:8444/v1/auth/callback` |
| `post_logout_redirect_uri` | `https://neodns.example:8444/` |

En desarrollo, usa `http://localhost:8081/v1/auth/callback` y
`http://localhost:8081/` y arranca NeoID con un issuer HTTP local. No se admiten
comodines ni coincidencias parciales.

El backend guarda el secreto en `deploy/secrets/oidc_client_secret` (o
`NEO_DNS_OIDC_CLIENT_SECRET_FILE`) y lo envía con `client_secret_basic`; PKCE
sigue siendo obligatorio. Con `NEO_DNS_ENV=production`, NeoDNS se niega a
arrancar sin secreto. Un cliente público solo sirve para desarrollo local.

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
neodns.publication.control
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
| `neodns.publication.control` | Congelar, reanudar y controlar el agente |
| `neodns.admin` | Administración avanzada |

## Roles de la organización

| Rol | Permisos |
|---|---|
| `neodns-viewer` | `zone.read`, `record.read`, `settings.read`, `services.read`, `publication.read` |
| `neodns-editor` | viewer + `zone.write`, `record.write` |
| `neodns-admin` | editor + `settings.write`, `publication.retry`, `publication.control`, `admin` |

Con `access_policy = roles`, solo un miembro con al menos uno de estos roles
puede completar la autorización. Asigna los roles desde la consola de NeoID.

## Verificación

1. `GET https://<neoid>/.well-known/openid-configuration` responde.
2. El cliente `neodns` existe, está activo, es confidencial y tiene un secreto configurado; PKCE sigue siendo obligatorio.
3. La redirect URI coincide carácter a carácter con `oidc.redirect_uri`.
4. Los scopes del cliente incluyen `neoid.permissions` y todos los `neodns.*`
   que aparecen en `neodns.toml`.
5. Un usuario con `neodns-viewer` completa el login y solo ve lectura.
6. Un usuario sin rol `neodns-*` recibe `access_denied` de NeoID.
7. El access token contiene `aud: neodns`, `org: homelab` y `permissions`.
8. UserInfo responde con `sub`, `org`, `org_id` y `permissions`.

En el despliegue LAN actual de NeoID: aplicación `neodns`, cliente `neodns`,
roles `neodns-viewer/editor/admin` y `neodns-admin` asignado a los propietarios
existentes. Sustituye `neodns.example` por el nombre o la IP reales de tu
despliegue; ambos deben coincidir con el certificado y con `public_url`.

## Rotación del secreto

NeoID 0.5 no permite rotar el secreto ni desactivar un cliente: solo se muestra
una vez, al registrarlo. Rotar exige un cliente nuevo (por ejemplo `neodns-2`)
con las mismas URIs y scopes, actualizar `oidc.client_id` y
`oidc.client_secret_file` en NeoDNS y dejar de usar el anterior. Las sesiones
existentes siguen siendo válidas hasta su caducidad o hasta que falle la
renovación con el secreto anterior.
