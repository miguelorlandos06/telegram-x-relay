/*
 * Telegram Relay — transporte S3 embebido.
 * Cliente del protocolo de túnel sobre almacenamiento S3 usado por
 * telegram_relay_vps. Implementación en Java puro (sin dependencias de
 * Android) para poder validar el protocolo en cualquier JVM.
 */
package org.thunderdog.challegram.relay;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/** Configuración del transporte relay del cliente. */
public final class S3RelayConfig {
  // Endpoint del bucket S3 que hace de canal de transporte.
  public final String baseUrl;
  // Secreto compartido (bytes) para HMAC y AES-GCM. Debe coincidir con el servidor.
  public final byte[] sharedSecret;
  // Cifrado AES-GCM de payloads (sobre TDS3). El servidor debe tener ENCRYPTION_ENABLED=true.
  public final boolean encryptionEnabled;
  // Intervalo de sondeo cuando no hay datos (ms). Menor = menor latencia, más peticiones.
  public final int pollIntervalMs;
  // Intervalo de sondeo de la cola de control (ms).
  public final int controlPollIntervalMs;
  // Tamaño máximo de frame hacia el servidor (bytes).
  public final int chunkSize;
  // Frames en vuelo máximos sin ack.
  public final int windowSize;
  // Enviar ack al servidor cada N frames leídos.
  public final int ackEvery;
  // Timeout de connect TCP al destino (ms).
  public final int connectTimeoutMs;
  // Timeout HTTP por petición (ms).
  public final int httpTimeoutMs;
  // Máximo de sesiones simultáneas (conexiones SOCKS5 atendidas).
  public final int maxSessions;
  // User-Agent de las peticiones al bucket.
  public final String userAgent;
  // Borrar frames tras leerlos (menos almacenamiento, sin reintentos).
  public final boolean deleteAfterRead;

  public S3RelayConfig(String baseUrl, byte[] sharedSecret, boolean encryptionEnabled,
                       int pollIntervalMs, int controlPollIntervalMs, int chunkSize, int windowSize,
                       int ackEvery, int connectTimeoutMs, int httpTimeoutMs, int maxSessions,
                       String userAgent, boolean deleteAfterRead) {
    this.baseUrl = stripTrailingSlash(baseUrl);
    this.sharedSecret = sharedSecret;
    this.encryptionEnabled = encryptionEnabled;
    this.pollIntervalMs = pollIntervalMs;
    this.controlPollIntervalMs = controlPollIntervalMs;
    this.chunkSize = chunkSize;
    this.windowSize = windowSize;
    this.ackEvery = ackEvery;
    this.connectTimeoutMs = connectTimeoutMs;
    this.httpTimeoutMs = httpTimeoutMs;
    this.maxSessions = maxSessions;
    this.userAgent = userAgent != null && !userAgent.trim().isEmpty() ? userAgent.trim() : "curl/8.23.0";
    this.deleteAfterRead = deleteAfterRead;
  }

  private static String stripTrailingSlash(String s) {
    if (s == null) return null;
    String t = s.trim();
    while (t.endsWith("/")) {
      t = t.substring(0, t.length() - 1);
    }
    return t;
  }

  /** Valores por defecto orientados a máxima velocidad (y silencio en idle). */
  public static S3RelayConfig defaults(String baseUrl, byte[] secret) {
    return new S3RelayConfig(
        baseUrl, secret, true,
        25,   // pollIntervalMs
        100,  // controlPollIntervalMs
        131072, // chunkSize (128 KiB: equilibrio PUT-latencia)
        32,   // windowSize
        8,    // ackEvery
        30000, 30000,
        32,
        "curl/8.23.0",
        false
    );
  }

  /**
   * Parser JSON minimalista para objetos planos {"k":"v","n":1,"b":true}.
   * Evita depender de org.json para que esta clase sea 100% portable a JVM.
   */
  public static Map<String, Object> parseFlatJson(String json) {
    Map<String, Object> out = new HashMap<>();
    if (json == null) return out;
    int i = 0, n = json.length();
    while (i < n) {
      while (i < n && (json.charAt(i) == '{' || json.charAt(i) == '}' || json.charAt(i) == ',' || Character.isWhitespace(json.charAt(i)))) {
        i++;
      }
      if (i >= n || json.charAt(i) != '"') break;
      StringBuilder key = new StringBuilder();
      i++;
      while (i < n && json.charAt(i) != '"') {
        if (json.charAt(i) == '\\' && i + 1 < n) { key.append(json.charAt(i + 1)); i += 2; }
        else { key.append(json.charAt(i)); i++; }
      }
      i++; // cerrar comilla
      while (i < n && (Character.isWhitespace(json.charAt(i)) || json.charAt(i) == ':')) i++;
      Object value;
      if (i < n && json.charAt(i) == '"') {
        StringBuilder val = new StringBuilder();
        i++;
        while (i < n && json.charAt(i) != '"') {
          if (json.charAt(i) == '\\' && i + 1 < n) { val.append(json.charAt(i + 1)); i += 2; }
          else { val.append(json.charAt(i)); i++; }
        }
        i++;
        value = val.toString();
      } else {
        int valStart = i;
        while (i < n && json.charAt(i) != ',' && json.charAt(i) != '}') i++;
        String raw = json.substring(valStart, i).trim();
        if ("true".equalsIgnoreCase(raw)) value = Boolean.TRUE;
        else if ("false".equalsIgnoreCase(raw)) value = Boolean.FALSE;
        else if (raw.isEmpty() || "null".equalsIgnoreCase(raw)) value = null;
        else {
          try { value = Long.parseLong(raw); }
          catch (NumberFormatException e) { value = raw; }
        }
      }
      out.put(key.toString(), value);
    }
    return out;
  }

  /** Construye la configuración desde un JSON plano. */
  public static S3RelayConfig fromJson(String json) {
    Map<String, Object> m = parseFlatJson(json);
    if (m == null || m.isEmpty()) return null;
    String baseUrl = (String) m.get("base_url");
    String secretHex = (String) m.get("secret_hex");
    if (baseUrl == null || baseUrl.trim().isEmpty()) return null;
    byte[] secret = null;
    if (secretHex != null && !secretHex.trim().isEmpty()) {
      secret = hexToBytes(secretHex.trim());
      if (secret == null || secret.length < 32) return null;
    }
    return new S3RelayConfig(
        baseUrl,
        secret,
        bool(m, "encryption_enabled", true),
        (int) longVal(m, "poll_interval_ms", 25, 5, 2000),
        (int) longVal(m, "control_poll_interval_ms", 100, 20, 5000),
        (int) longVal(m, "chunk_size", 131072, 4096, 8388608),
        (int) longVal(m, "window_size", 32, 1, 128),
        (int) longVal(m, "ack_every", 8, 1, 32),
        (int) longVal(m, "connect_timeout_ms", 30000, 1000, 180000),
        (int) longVal(m, "http_timeout_ms", 30000, 2000, 120000),
        (int) longVal(m, "max_sessions", 16, 1, 64),
        str(m, "user_agent", "curl/8.23.0"),
        bool(m, "delete_after_read", false)
    );
  }

  private static long longVal(Map<String, Object> m, String key, long def, long min, long max) {
    Object v = m.get(key);
    long out = def;
    if (v instanceof Number) out = ((Number) v).longValue();
    else if (v != null) {
      try { out = Long.parseLong(String.valueOf(v)); } catch (NumberFormatException ignored) { }
    }
    if (out < min) out = min;
    if (out > max) out = max;
    return out;
  }

  private static boolean bool(Map<String, Object> m, String key, boolean def) {
    Object v = m.get(key);
    if (v instanceof Boolean) return (Boolean) v;
    if (v != null) return "true".equalsIgnoreCase(String.valueOf(v));
    return def;
  }

  private static String str(Map<String, Object> m, String key, String def) {
    Object v = m.get(key);
    return v instanceof String ? (String) v : def;
  }

  public static byte[] hexToBytes(String hex) {
    if (hex == null) return null;
    hex = hex.trim();
    if (hex.length() % 2 != 0) return null;
    byte[] out = new byte[hex.length() / 2];
    for (int i = 0; i < out.length; i++) {
      int hi = Character.digit(hex.charAt(i * 2), 16);
      int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
      if (hi < 0 || lo < 0) return null;
      out[i] = (byte) ((hi << 4) | lo);
    }
    return out;
  }

  public static String bytesToHex(byte[] bytes) {
    StringBuilder sb = new StringBuilder(bytes.length * 2);
    for (byte b : bytes) {
      sb.append(Character.forDigit((b >> 4) & 0xF, 16));
      sb.append(Character.forDigit(b & 0xF, 16));
    }
    return sb.toString();
  }

  /** Lee un InputStream completo a String (UTF-8). */
  public static String readFully(InputStream in) throws IOException {
    BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
    StringBuilder sb = new StringBuilder();
    int c;
    while ((c = reader.read()) != -1) {
      sb.append((char) c);
      if (sb.length() > 1 << 20) break;
    }
    return sb.toString();
  }
}
