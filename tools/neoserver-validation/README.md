# Validación NeoServer F3 (NeoDNS)

Arnés de compilación y contrato para validar `neosdk-neoserver 0.3.0` desde NeoDNS como consumidor
potencial.

- Depende de `neodns-core` (tipo `Zone` real) y de `neosdk` con la feature mínima `neoserver`
  (`default-features = false`).
- Ejercita contra un servidor Axum simulado el contrato v1: `GET /capabilities`, bearer delegado,
  paginación por cursor, ETag/If-Match, `Idempotency-Key` y `problem+json` 412.
- Es un workspace Cargo independiente (`[workspace]`) para no alterar la resolución ni el CI de
  NeoDNS. Depende del tag publicado `v0.3.0` de NeoSDK.

```bash
cargo test --manifest-path tools/neoserver-validation/Cargo.toml
```
