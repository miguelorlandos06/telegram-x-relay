# Telegram Relay

**Telegram Relay** es un cliente de Telegram basado en [Telegram X](https://github.com/TGX-Android/Telegram-X) (TDLib) cuyo transporte de red es un **túnel sobre almacenamiento S3**: toda la conexión MTProto viaja encapsulada en peticiones HTTP anónimas `PUT`/`GET`/`DELETE` a un bucket S3, como si la propia app fuera un cliente del servidor de objetos. El servidor de salida (egress) es [`telegram_relay_vps`](https://github.com/miguelorlandos06/telegram-relay-vps), que sondea el bucket y diala los datacenters de Telegram.

## Cómo funciona

```
TDLib ──(MTProto)──> SOCKS5 embebido (127.0.0.1, invisible)
                          │
                          ▼ frames TDV2 en sobres TDS3 (HMAC + AES-256-GCM)
                     Bucket S3  ←── peticiones anónimas con UA curl/8.23.0
                          │
                          ▼ poll
                telegram_relay_vps (egress, Go)
                          │
                          ▼ net.Dial
                DC de Telegram (149.154.160.0/20, 91.108.0.0/16)
```

- **Sin proxy interno configurable**: TDLib no usa ningún proxy de usuario. El método `Tdlib.setProxy()` intercepta toda configuración y enruta SIEMPRE por el SOCKS5 local embebido cuando el relay está operativo. Si el relay no está configurado, la app funciona como Telegram X normal (conexión directa).
- **Cifrado extremo a extremo del canal**: cada objeto S3 es un sobre `TDS3` (HMAC-SHA256 del secreto compartido + AES-256-GCM). El bucket solo ve tráfico S3 opaco.
- **Fingerprint**: peticiones indistinguibles de `curl` accediendo a un bucket.

## Cambios sobre Telegram X

| Fichero | Cambio |
| --- | --- |
| `app/src/main/java/org/thunderdog/challegram/relay/` | Nuevo: `S3RelayConfig` (config), `S3RelaySession` (protocolo TDV2/TDS3, ventana, acks), `Socks5RelayServer` (SOCKS5 local), `RelayController` (arranque + proxy TDLib) |
| `app/src/main/java/org/thunderdog/challegram/BaseApplication.kt` | Arranca `RelayController` en `onCreate()` |
| `app/src/main/java/org/thunderdog/challegram/telegram/Tdlib.java` | `setProxy()` enruta por el relay cuando está activo |
| `app/src/main/assets/relay/relay_config.json` | Configuración del transporte (bucket + secreto; se inyecta en build) |
| `.github/workflows/build-apk.yml` | CI: compila el APK armeabi-v7a firmado |

## Configuración del transporte

El asset `app/src/main/assets/relay/relay_config.json` (se sobrescribe en CI desde los secrets `RELAY_BASE_URL` y `RELAY_SHARED_SECRET`):

```json
{
  "base_url": "https://mi-bucket/prefijo",
  "secret_hex": "<64 hex chars, igual que PROXY_SHARED_SECRET del servidor>",
  "poll_interval_ms": 25,
  "chunk_size": 131072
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
