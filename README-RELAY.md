# Telegram Relay

**Telegram Relay** es un cliente de Telegram basado en [Telegram X](https://github.com/TGX-Android/Telegram-X) (TDLib) cuyo transporte de red es un **túnel sobre almacenamiento S3**: toda la conexión MTProto viaja encapsulada en peticiones HTTP anónimas `PUT`/`GET` a un bucket S3, como si la propia app fuera un cliente del servidor de objetos. El servidor de salida (egress) es [`telegram-relay-vps`](https://github.com/miguelorlandos06/telegram-relay-vps), que monitorea el bucket con goroutines (LIST cada 50 ms) y conecta con los datacenters de Telegram.

## Cómo funciona

```
TDLib (parcheado: transporte nativo)
   │  socket unix abstracto "\0relay_transport" + handshake relay
   ▼
RelayTransportServer (en la APK)
   │  conexiones TRP: pet_user_<uid>_id_<r64>.bin → resp_user_<uid>_id_<r64>[_k].bin
   ▼            peticiones anónimas con UA curl/8.23.0
Bucket S3  ◄────────────────────────────────────►  server.go (egress, Go: LIST cada 50 ms)
                                                        │
                                                        ▼  net.Dial
                                               DC de Telegram (MTProto)
```

- **Transporte NATIVO, sin SOCKS5**: TDLib está parcheado (`RelayTransport`, `SocketFd::open_abstract_unix`): cuando su proxy lleva el marcador de usuario `relay-native`, conecta al socket unix abstracto de la APK y envía un handshake propio `[hostLen][host][port u16]` → `ACK`. Después el flujo es MTProto puro. **No existe ningún servidor SOCKS5 en la app** y no hay listener TCP visible en la pila de red.
- **La APK nunca lista el bucket**: conoce el nombre exacto de cada respuesta (`resp_user_<uid>_id_<r64>.bin` deriva del id aleatorio de 64 caracteres de su petición) y hace polling `GET` de ese objeto exacto.
- **Chunks ultrapequeños**: cada petición lleva como máximo `chunk_size` bytes (16 KiB por defecto) con reintento idempotente por nombre, tolerante a conexiones muy malas.
- **Orden garantizado**: cada chunk de respuesta lleva un contador global `rseq` por conexión; la APK reordena por `rseq` y el byte-stream de MTProto nunca se corrompe aunque el polling se cruce.
- **Push en reposo**: cuando no hay peticiones en vuelo, el servidor publica actualizaciones en `resp_user_<uid>_c<conn>_push_<n>.bin` (contador incremental que la APK va sondeando).
- **Cifrado extremo a extremo del canal**: cada objeto S3 es un sobre `TDS3` (HMAC-SHA256 del secreto compartido + AES-256-GCM). El bucket solo ve tráfico S3 opaco.
- **Fingerprint**: peticiones indistinguibles de `curl` accediendo a un bucket.
- **Id de usuario real**: los objetos se nombran con el id de Telegram del usuario (`pet_user_<uid>_id_…`) en cuanto se conoce; antes de la primera autorización se usa un id de instalación estable.

## Cambios sobre Telegram X

| Fichero | Cambio |
| --- | --- |
| `app/src/main/java/org/thunderdog/challegram/relay/` | `RelayConnection` (protocolo TRP: pets, cadenas resp, push, reorder rseq), `RelayTransportServer` (socket unix abstracto + handshake nativo), `RelayController` (arranque + proxy marcador + uid) |
| `app/src/main/java/org/thunderdog/challegram/BaseApplication.kt` | Arranca `RelayController` en `onCreate()` |
| `app/src/main/java/org/thunderdog/challegram/telegram/Tdlib.java` | `setProxy()` enruta por el transporte nativo cuando está activo; notifica el uid real a `RelayController` |
| `app/src/main/assets/relay/relay_config.json` | Configuración del transporte (bucket + secreto; se inyecta en build) |
| `tdlib` (submodule) | Parche `RelayTransport` + `SocketFd::open_abstract_unix` en TDLib: transporte nativo, eliminación del protocolo SOCKS5 |
| `.github/workflows/build-apk.yml` | CI: compila el APK armeabi-v7a firmado |

## Configuración del transporte

El asset `app/src/main/assets/relay/relay_config.json` (se sobrescribe en CI desde los secrets `RELAY_BASE_URL` y `RELAY_SHARED_SECRET`):

```json
{
  "base_url": "https://s3.todus.cu/public/telegram/relay",
  "secret_hex": "<64 hex chars, igual que PROXY_SHARED_SECRET del servidor>",
  "encryption_enabled": true,
  "poll_interval_ms": 50,
  "poll_max_interval_ms": 160,
  "push_poll_interval_ms": 100,
  "chunk_size": 16384
}
```

También admite override en runtime: fichero `relay_config.json` en el almacenamiento privado de la app (`/data/data/org.thunderdog.challegram/files/`, se puede empujar con `adb push`).

## Compilación

Automática con GitHub Actions (workflow `build-apk.yml`):

- `RELAY_BASE_URL` (secret): URL del bucket.
- `RELAY_SHARED_SECRET` (secret): hex de 64 caracteres, igual que el servidor.
- `RELAY_SIGNING_B64` (secret): base64 de un tar.gz con `telegram-relay.jks` + `keystore.properties` (firma de producción).

Manual: sigue las [instrucciones de Telegram X](README.md) y ejecuta `./gradlew -Pabi=armeabi-v7a assembleLatestRelease`.

## Licencias

Telegram X y este fork son GPL-3.0. El código del transporte relay es código del usuario del proyecto.
