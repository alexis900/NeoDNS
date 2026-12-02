# Aislamiento OS-level del agente

`neodns-bind-agent.service` ejecuta el agente con un UID dedicado, sin
capacidades, con `ProtectSystem=strict` y solo dos rutas escribibles: el almacén
de publicación y el directorio del ancla.

El perfil AppArmor limita el binario del agente a leer configuración y secretos y
escribir únicamente en el almacén y el ancla. Cárgalo con:

```bash
sudo install -m 0644 neodns-bind-agent /etc/apparmor.d/neodns-bind-agent
sudo apparmor_parser -r /etc/apparmor.d/neodns-bind-agent
```

**Límite real:** AppArmor y los permisos POSIX distinguen UID y perfiles de
ejecutable, no dos procesos distintos con la misma UID. Un proceso ajeno que se
ejecute con el UID `neodns` y sin el perfil AppArmor conserva los permisos DAC
del UID. Para bloquearlo hace falta una política MAC que confíne *todos* los
procesos de ese UID (SELinux con usuario confinado / AppArmor con transición
obligatoria), un UID exclusivo sin acceso a un shell, o separación de
privilegios con un helper que sea el único propietario del almacén. El agente ya
detecta cualquier alteración con hashes, marcadores firmados, AXFR, ancla local y
suelo del servidor, pero la prevención total es una decisión de despliegue.
