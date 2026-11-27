/*
 * Telegram Relay — sesión del túnel S3.
 * Implementa el lado cliente del protocolo de telegram_relay_vps:
 * sobres TDS2/TDS3 (HMAC-SHA256 + AES-256-GCM), frames TDV2, ventana,
 * acks y fin, todo sobre PUT/GET/DELETE anónimos a un bucket S3.
 * Java puro: sin dependencias de Android.
 */
package org.thunderdog.challegram.relay;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Una sesión = una conexión TCP tunelada a través del bucket S3.
 *
 * Ciclo de vida:
 *  1. register(): PUT target + append a la cola.
 *  2. waitReady(): sondea el estado hasta que el relay marque "ready".
 *  3. upThread: lee del socket local y PUT frames c2s; al EOF, fin c2s.
 *  4. downThread: GET frames s2c y escribe al socket; acks periódicos.
 *  5. close(): PUT close para que el relay libere la sesión.
 */
public final class S3RelaySession implements Runnable {
  static final byte[] FRAME_MAGIC = {'T', 'D', 'V', '2'};
  static final byte FRAME_VERSION = 2;
  static final byte[] ENVELOPE_MAGIC_LEGACY = {'T', 'D', 'S', '2'};
  static final byte[] ENVELOPE_MAGIC_SECURE = {'T', 'D', 'S', '3'};
  static final int TAG_SIZE = 32;
  static final int NONCE_SIZE = 12;
  static final int FRAME_HEADER_SIZE = 4 + 1 + 8 + 4 + 4;
  static final String KDF_INFO = "todus-relay-v1/encryption-key";

  private static final SecureRandom RANDOM = new SecureRandom();

  public interface Listener {
    void onSessionClosed(S3RelaySession session);
  }

  final S3RelayConfig config;
  final String sessionId;
  final String host;
  final int port;
  private final SocketSupplier socketSupplier;

  private volatile java.net.Socket localSocket;
  private volatile OutputStream localOut;
  private volatile InputStream localIn;

  private final AtomicBoolean closed = new AtomicBoolean(false);
  private final AtomicBoolean finSent = new AtomicBoolean(false);
  private final AtomicLong txBytes = new AtomicLong();
  private final AtomicLong rxBytes = new AtomicLong();
  private final Listener listener;

  private final byte[] secret;
  private final byte[] aesKey; // derivada, solo si encryptionEnabled

  private Thread upThread, downThread;

  public interface SocketSupplier {
    java.net.Socket open() throws IOException;
  }

  public S3RelaySession(S3RelayConfig config, String host, int port, SocketSupplier socketSupplier, Listener listener) {
    this.config = config;
    this.host = host;
    this.port = port;
    this.socketSupplier = socketSupplier;
    this.listener = listener;
    byte[] idBytes = new byte[10];
    RANDOM.nextBytes(idBytes);
    this.sessionId = S3RelayConfig.bytesToHex(idBytes);
    this.secret = config.sharedSecret;
    this.aesKey = config.encryptionEnabled && secret != null ? deriveAesKey(secret) : null;
  }

  // ─── Claves del protocolo ───

  static String queueKey(int slot) {
    return slot <= 0 ? "_v2_queue.txt" : "_v2_queue_" + slot + ".txt";
  }
  static String targetKey(String id) { return "_v2_target_" + id + ".json"; }
  static String statusKey(String id) { return "_v2_status_" + id + ".json"; }
  static String closeKey(String id) { return "_v2_close_" + id + ".txt"; }
  static String dataKey(String dir, String id, long seq) {
    return String.format("_v2_%s_%s_%016d.bin", dir, id, seq);
  }
  static String ackKey(String dir, String id) { return String.format("_v2_ack_%s_%s.txt", dir, id); }
  static String finKey(String dir, String id) { return String.format("_v2_fin_%s_%s.txt", dir, id); }

  // ─── Criptografía ───

  static byte[] deriveAesKey(byte[] secret) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(secret, "HmacSHA256"));
      return mac.doFinal(KDF_INFO.getBytes(StandardCharsets.US_ASCII));
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private byte[] hmac(byte[] keyBytes, byte[]... parts) {
    try {
      Mac mac = Mac.getInstance("HmacSHA256");
      mac.init(new SecretKeySpec(keyBytes, "HmacSHA256"));
      for (byte[] p : parts) {
        if (p != null) mac.update(p);
      }
      return mac.doFinal();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private byte[] encryptAesGcm(byte[] key, byte[] plain) {
    try {
      byte[] nonce = new byte[NONCE_SIZE];
      RANDOM.nextBytes(nonce);
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
      byte[] ct = cipher.doFinal(plain);
      byte[] out = new byte[nonce.length + ct.length];
      System.arraycopy(nonce, 0, out, 0, nonce.length);
      System.arraycopy(ct, 0, out, nonce.length, ct.length);
      return out;
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  private byte[] decryptAesGcm(byte[] key, byte[] blob) {
    try {
      if (blob.length < NONCE_SIZE + 16) return null;
      Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
      cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, blob, 0, NONCE_SIZE));
      return cipher.doFinal(blob, NONCE_SIZE, blob.length - NONCE_SIZE);
    } catch (Exception e) {
      return null;
    }
  }

  /** Sobre autenticado: TDS3 (HMAC + AES-GCM) o TDS2 (HMAC + plaintext). */
  byte[] seal(String key, byte[] data) {
    byte[] magic;
    byte[] blob;
    if (config.encryptionEnabled && aesKey != null) {
      blob = encryptAesGcm(aesKey, data);
      magic = ENVELOPE_MAGIC_SECURE;
    } else {
      blob = data;
      magic = ENVELOPE_MAGIC_LEGACY;
    }
    byte[] tag = hmac(secret, key.getBytes(StandardCharsets.UTF_8), new byte[]{0}, blob);
    byte[] out = new byte[4 + TAG_SIZE + blob.length];
    System.arraycopy(magic, 0, out, 0, 4);
    System.arraycopy(tag, 0, out, 4, TAG_SIZE);
    System.arraycopy(blob, 0, out, 4 + TAG_SIZE, blob.length);
    return out;
  }

  /** Abre un sobre (TDS2 o TDS3). Devuelve null si es inválido. */
  byte[] open(String key, byte[] envelope) {
    if (envelope == null || envelope.length < 4 + TAG_SIZE) return null;
    boolean legacy = Arrays.equals(envelope, 0, 4, ENVELOPE_MAGIC_LEGACY, 0, 4);
    boolean secure = Arrays.equals(envelope, 0, 4, ENVELOPE_MAGIC_SECURE, 0, 4);
    if (!legacy && !secure) return null;
    byte[] tag = Arrays.copyOfRange(envelope, 4, 4 + TAG_SIZE);
    byte[] blob = Arrays.copyOfRange(envelope, 4 + TAG_SIZE, envelope.length);
    byte[] expected = hmac(secret, key.getBytes(StandardCharsets.UTF_8), new byte[]{0}, blob);
    if (!constantTimeEquals(tag, expected)) return null;
    if (secure) {
      if (aesKey == null) return null;
      return decryptAesGcm(aesKey, blob);
    }
    return blob;
  }

  private static boolean constantTimeEquals(byte[] a, byte[] b) {
    if (a == null || b == null || a.length != b.length) return false;
    int diff = 0;
    for (int i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  // ─── Frame TDV2 ───

  static byte[] encodeFrame(long seq, byte[] payload, int len) {
    byte[] out = new byte[FRAME_HEADER_SIZE + len];
    System.arraycopy(FRAME_MAGIC, 0, out, 0, 4);
    out[4] = FRAME_VERSION;
    putLongBE(out, 5, seq);
    putIntBE(out, 13, len);
    long crc = crc32(payload, len);
    putIntBE(out, 17, (int) crc);
    System.arraycopy(payload, 0, out, FRAME_HEADER_SIZE, len);
    return out;
  }

  /** Decodifica un frame; devuelve payload o null si es inválido. */
  static byte[] decodeFrame(byte[] raw, long expectedSeq) {
    if (raw == null || raw.length < FRAME_HEADER_SIZE) return null;
    if (!Arrays.equals(raw, 0, 4, FRAME_MAGIC, 0, 4) || raw[4] != FRAME_VERSION) return null;
    if (getLongBE(raw, 5) != expectedSeq) return null;
    int len = getIntBE(raw, 13);
    if (raw.length - FRAME_HEADER_SIZE != len) return null;
    byte[] payload = Arrays.copyOfRange(raw, FRAME_HEADER_SIZE, raw.length);
    if ((int) crc32(payload, payload.length) != getIntBE(raw, 17)) return null;
    return payload;
  }

  static long crc32(byte[] data, int len) {
    long crc = 0xFFFFFFFFL;
    for (int i = 0; i < len; i++) {
      crc ^= (data[i] & 0xFF);
      for (int k = 0; k < 8; k++) {
        crc = (crc >>> 1) ^ (0xEDB88320L & (-(crc & 1)));
      }
    }
    return crc ^ 0xFFFFFFFFL;
  }

  static void putLongBE(byte[] b, int off, long v) {
    for (int i = 0; i < 8; i++) b[off + i] = (byte) (v >>> (56 - 8 * i));
  }
  static long getLongBE(byte[] b, int off) {
    long v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | (b[off + i] & 0xFF);
    return v;
  }
  static void putIntBE(byte[] b, int off, int v) {
    b[off] = (byte) (v >>> 24); b[off + 1] = (byte) (v >>> 16);
    b[off + 2] = (byte) (v >>> 8); b[off + 3] = (byte) v;
  }
  static int getIntBE(byte[] b, int off) {
    return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16) | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
  }

  // ─── HTTP al bucket ───

  private String urlFor(String key) {
    return config.baseUrl + "/" + key;
  }

  private HttpURLConnection openConnection(String url, String method) throws IOException {
    HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
    conn.setConnectTimeout(config.httpTimeoutMs);
    conn.setReadTimeout(config.httpTimeoutMs);
    conn.setRequestMethod(method);
    conn.setRequestProperty("User-Agent", config.userAgent);
    return conn;
  }

  interface GetResult {
    byte[] data();      // null si ausente
    boolean forbidden();
    boolean networkError();
  }

  GetResult httpGet(String key) {
    HttpURLConnection conn = null;
    try {
      conn = openConnection(urlFor(key), "GET");
      int code = conn.getResponseCode();
      if (code == 200) {
        byte[] body = readAll(conn.getInputStream());
        byte[] plain = open(key, body);
        if (plain == null) return new GetResultImpl(null, false, false); // sobre inválido
        return new GetResultImpl(plain, false, false);
      }
      if (code == 404) return new GetResultImpl(null, false, false);
      return new GetResultImpl(null, code == 403 || code == 401, false);
    } catch (IOException e) {
      if (conn != null) conn.disconnect();
      return new GetResultImpl(null, false, true);
    }
    // Sin disconnect en éxito: el pool de keep-alive reutiliza la conexión TLS.
  }

  boolean httpPut(String key, byte[] sealedPayload) {
    HttpURLConnection conn = null;
    try {
      conn = openConnection(urlFor(key), "PUT");
      conn.setDoOutput(true);
      conn.setFixedLengthStreamingMode(sealedPayload.length);
      OutputStream out = conn.getOutputStream();
      out.write(sealedPayload);
      out.flush();
      int code = conn.getResponseCode();
      if (code >= 200 && code < 300) {
        try { readAll(conn.getInputStream()); } catch (IOException ignored) { }
        return true;
      }
      conn.disconnect();
      return false;
    } catch (IOException e) {
      if (conn != null) conn.disconnect();
      return false;
    }
    // Sin disconnect en éxito: keep-alive.
  }

  void httpDelete(String key) {
    HttpURLConnection conn = null;
    try {
      conn = openConnection(urlFor(key), "DELETE");
      conn.getResponseCode();
    } catch (IOException ignored) {
    } finally {
      if (conn != null) conn.disconnect();
    }
  }

  static byte[] readAll(InputStream in) throws IOException {
    java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    int n;
    while ((n = in.read(buf)) > 0) {
      bos.write(buf, 0, n);
      if (bos.size() > (1 << 24)) break; // 16MB de salvaguarda
    }
    return bos.toByteArray();
  }

  private static final class GetResultImpl implements GetResult {
    final byte[] data;
    final boolean forbidden, networkError;
    GetResultImpl(byte[] data, boolean forbidden, boolean networkError) {
      this.data = data;
      this.forbidden = forbidden;
      this.networkError = networkError;
    }
    public byte[] data() { return data; }
    public boolean forbidden() { return forbidden; }
    public boolean networkError() { return networkError; }
  }

  // ─── Registro de sesión ───

  /** PUT target + append a la cola. */
  void register() throws IOException {
    String targetJson = "{\"version\":2,\"mode\":\"tcp\",\"host\":\"" + jsonEscape(host) + "\",\"port\":" + port + "}";
    if (!httpPut(targetKey(sessionId), seal(targetKey(sessionId), targetJson.getBytes(StandardCharsets.UTF_8)))) {
      throw new IOException("no se pudo escribir el target en el bucket");
    }
    appendToQueue();
  }

  private void appendToQueue() {
    int slot = (int) (Math.abs(sessionId.hashCode()) % 4L);
    String qk = queueKey(slot);
    GetResult existing = httpGet(qk);
    String content = existing.data() != null ? new String(existing.data(), StandardCharsets.UTF_8).trim() : "";
    if (content.contains(sessionId)) return;
    StringBuilder sb = new StringBuilder(content);
    if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') sb.append('\n');
    sb.append(sessionId).append('\n');
    // Recorte defensivo: la cola no debe crecer sin límite.
    String updated = sb.toString();
    int lines = 0, idx = 0;
    while (idx < updated.length()) {
      int next = updated.indexOf('\n', idx);
      if (next < 0) break;
      lines++;
      idx = next + 1;
    }
    if (lines > 256) {
      // conserva solo las últimas 128 líneas
      int skip = updated.indexOf('\n');
      for (int i = 0; i < lines - 128; i++) {
        int nl = updated.indexOf('\n', skip + 1);
        if (nl < 0) break;
        skip = nl;
      }
      updated = updated.substring(skip + 1);
    }
    httpPut(qk, seal(qk, updated.getBytes(StandardCharsets.UTF_8)));
  }

  private static String jsonEscape(String s) {
    StringBuilder sb = new StringBuilder(s.length() + 8);
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"': sb.append("\\\""); break;
        case '\\': sb.append("\\\\"); break;
        case '\n': sb.append("\\n"); break;
        case '\r': sb.append("\\r"); break;
        case '\t': sb.append("\\t"); break;
        default:
          if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
          else sb.append(c);
      }
    }
    return sb.toString();
  }

  /** Espera a que el relay marque la sesión como ready. */
  boolean waitReady(long timeoutMs) throws IOException {
    long deadline = System.currentTimeMillis() + timeoutMs;
    while (System.currentTimeMillis() < deadline && !closed.get()) {
      GetResult res = httpGet(statusKey(sessionId));
      if (res.data() != null) {
        String json = new String(res.data(), StandardCharsets.UTF_8);
        java.util.Map<String, Object> m = S3RelayConfig.parseFlatJson(json);
        String state = m.get("state") instanceof String ? (String) m.get("state") : null;
        if ("ready".equals(state)) return true;
        if ("error".equals(state)) {
          String message = m.get("message") instanceof String ? (String) m.get("message") : "error";
          throw new IOException("relay: " + message);
        }
      }
      sleepQuiet(config.controlPollIntervalMs);
    }
    return false;
  }

  // ─── Bucles de datos ───

  /** Hilo de subida: socket local → frames c2s en el bucket. */
  private void upLoop() {
    byte[] buf = new byte[config.chunkSize];
    long seq = 0;
    long acked = -1;
    long lastAckPoll = 0;
    try {
      while (!closed.get()) {
        // Control de ventana: no más de windowSize frames sin confirmar.
        if (seq - acked > config.windowSize) {
          long now = System.currentTimeMillis();
          if (now - lastAckPoll >= 50) {
            lastAckPoll = now;
            GetResult ack = httpGet(ackKey("c2s", sessionId));
            if (ack.data() != null) {
              acked = parseCounter(ack.data());
            }
          }
          if (seq - acked > config.windowSize) {
            sleepQuiet(config.pollIntervalMs);
            continue;
          }
        }
        int n = localIn.read(buf);
        if (n < 0) {
          break; // EOF local
        }
        if (n == 0) continue;
        // Coalescencia: si hay más datos disponibles, llenar el chunk.
        while (n < buf.length && localIn.available() > 0) {
          int more = localIn.read(buf, n, buf.length - n);
          if (more <= 0) break;
          n += more;
        }
        byte[] frame = encodeFrame(seq, buf, n);
        if (!httpPut(dataKey("c2s", sessionId, seq), seal(dataKey("c2s", sessionId, seq), frame))) {
          // Reintentar el frame antes de rendirse.
          boolean ok = false;
          for (int retry = 0; retry < 3 && !ok && !closed.get(); retry++) {
            sleepQuiet(50);
            ok = httpPut(dataKey("c2s", sessionId, seq), seal(dataKey("c2s", sessionId, seq), frame));
          }
          if (!ok) break;
        }
        if (config.deleteAfterRead) {
          // nada: los c2s los borra el servidor
        }
        txBytes.addAndGet(n);
        seq++;
      }
    } catch (IOException ignored) {
    }
    // Fin de stream: avisar al relay.
    if (!finSent.getAndSet(true)) {
      httpPut(finKey("c2s", sessionId), seal(finKey("c2s", sessionId), counterBytes(seq)));
    }
  }

  /** Hilo de bajada: frames s2c del bucket → socket local. */
  private void downLoop() {
    long seq = 0;
    long lastAck = -1;
    long sinceAck = 0;
    long lastAckTime = System.currentTimeMillis();
    boolean finSeen = false;
    long finValue = -1;
    while (!closed.get()) {
      GetResult res = httpGet(dataKey("s2c", sessionId, seq));
      if (res.data() != null) {
        byte[] frame = res.data();
        byte[] payload = decodeFrame(frame, seq);
        if (payload != null) {
          try {
            localOut.write(payload);
            localOut.flush();
          } catch (IOException e) {
            break;
          }
          rxBytes.addAndGet(payload.length);
        }
        if (config.deleteAfterRead) {
          httpDelete(dataKey("s2c", sessionId, seq));
        }
        seq++;
        sinceAck++;
        // Ack periódico para desbloquear la ventana del relay.
        if (sinceAck >= config.ackEvery || System.currentTimeMillis() - lastAckTime > 250) {
          httpPut(ackKey("s2c", sessionId), seal(ackKey("s2c", sessionId), counterBytes(seq)));
          lastAck = seq;
          sinceAck = 0;
          lastAckTime = System.currentTimeMillis();
        }
        continue; // sin sleep: leer el siguiente frame de inmediato
      }
      // No hay datos: comprobar fin, cerrar y ack.
      if (System.currentTimeMillis() - lastAckTime > 500 && lastAck != seq) {
        httpPut(ackKey("s2c", sessionId), seal(ackKey("s2c", sessionId), counterBytes(seq)));
        lastAck = seq;
        lastAckTime = System.currentTimeMillis();
        sinceAck = 0;
      }
      if (!finSeen) {
        GetResult fin = httpGet(finKey("s2c", sessionId));
        if (fin.data() != null) {
          finSeen = true;
          finValue = parseCounter(fin.data());
        }
      }
      if (finSeen && seq >= finValue) {
        break; // stream completo
      }
      if (finSeen && System.currentTimeMillis() - lastAckTime > 30000) {
        break; // timeout tras fin
      }
      sleepQuiet(config.pollIntervalMs);
    }
  }

  // ─── API pública ───

  /**
   * Abre la sesión de forma bloqueante: registra, espera ready, bombea
   * datos y NO devuelve hasta que el túnel termina (EOF local, fin del
   * relay o cierre). El llamador (handler SOCKS5) vive lo que la sesión.
   */
  public void run() {
    try {
      localSocket = socketSupplier.open();
      localSocket.setTcpNoDelay(true);
      localIn = localSocket.getInputStream();
      localOut = localSocket.getOutputStream();
      register();
      if (!waitReady(config.connectTimeoutMs)) {
        throw new IOException("timeout esperando al relay");
      }
    } catch (IOException e) {
      closeInternal();
      return;
    }
    upThread = new Thread(this::upLoop, "relay-up-" + sessionId);
    downThread = new Thread(this::downLoop, "relay-down-" + sessionId);
    upThread.setDaemon(true);
    downThread.setDaemon(true);
    upThread.start();
    downThread.start();
    // La bajada manda: cuando termina (fin del relay), cerramos todo.
    try {
      downThread.join();
    } catch (InterruptedException ignored) {
      Thread.currentThread().interrupt();
    }
    closeInternal(); // cierra el socket → desbloquea upLoop
    try {
      upThread.join(2000);
    } catch (InterruptedException ignored) {
      Thread.currentThread().interrupt();
    }
  }

  public void close() {
    closeInternal();
  }

  private void closeInternal() {
    if (closed.getAndSet(true)) return;
    if (!finSent.getAndSet(true)) {
      try {
        httpPut(finKey("c2s", sessionId), seal(finKey("c2s", sessionId), counterBytes(0)));
      } catch (Throwable ignored) { }
    }
    httpPut(closeKey(sessionId), seal(closeKey(sessionId), new byte[]{'1'}));
    try {
      if (localSocket != null) localSocket.close();
    } catch (IOException ignored) { }
    if (config.deleteAfterRead) {
      cleanupKeys();
    }
    if (listener != null) {
      listener.onSessionClosed(this);
    }
  }

  private void cleanupKeys() {
    httpDelete(targetKey(sessionId));
    httpDelete(statusKey(sessionId));
    httpDelete(closeKey(sessionId));
    httpDelete(ackKey("c2s", sessionId));
    httpDelete(ackKey("s2c", sessionId));
    httpDelete(finKey("c2s", sessionId));
    httpDelete(finKey("s2c", sessionId));
  }

  public boolean isClosed() {
    return closed.get();
  }

  public long txBytes() {
    return txBytes.get();
  }

  public long rxBytes() {
    return rxBytes.get();
  }

  static byte[] counterBytes(long v) {
    return Long.toString(v).getBytes(StandardCharsets.UTF_8);
  }

  static long parseCounter(byte[] raw) {
    if (raw == null || raw.length == 0) return 0;
    try {
      return Long.parseLong(new String(raw, StandardCharsets.UTF_8).trim());
    } catch (NumberFormatException e) {
      return 0;
    }
  }

  static void sleepQuiet(long ms) {
    if (ms <= 0) return;
    try {
      Thread.sleep(ms);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
