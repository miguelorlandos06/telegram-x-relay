/*
 * Telegram Relay — conexión TRP (Telegram Relay Protocol) sobre S3.
 *
 * Implementa el lado cliente del protocolo pet_/resp_ de server.go:
 *
 *   - Cada conexión virtual de TDLib genera peticiones
 *     pet_user_<uid>_id_<64 hex aleatorios>.bin
 *   - El servidor responde resp_user_<uid>_id_<r64>[_k].bin en cadenas
 *     (flag MORE) y un canal push resp_user_<uid>_c<conn>_push_<n>[_k].bin
 *     cuando no hay peticiones en vuelo.
 *   - La APK NUNCA lista el bucket: conoce el nombre exacto de cada
 *     respuesta y hace polling GET del punto.
 *   - Cada chunk lleva un contador global rseq por conexión: el cliente
 *     reordena por rseq y el byte-stream MTProto nunca se corrompe.
 *
 * Todos los objetos viajan en sobres TDS3 (HMAC-SHA256 + AES-256-GCM)
 * con la misma construcción criptográfica de la generación anterior.
 */
package org.thunderdog.challegram.relay;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Queue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Una conexión virtual TDLib ⇄ DC transportada por el bucket S3. */
public final class RelayConnection implements Runnable {
  // ─── Constantes del protocolo TRP v1 ───
  static final byte[] MAGIC = {'T', 'R', 'P', '1'};
  static final byte[] ENVELOPE_MAGIC_LEGACY = {'T', 'D', 'S', '2'};
  static final byte[] ENVELOPE_MAGIC_SECURE = {'T', 'D', 'S', '3'};
  static final int TAG_SIZE = 32;      // HMAC-SHA256
  static final int NONCE_SIZE = 12;    // AES-GCM
  static final int PET_HEADER_SIZE = 4 + 1 + 4 + 8 + 1;  // magic+flags+seq+conn+rsv
  static final int RESP_HEADER_SIZE = 4 + 1 + 4;          // magic+flags+rseq
  static final String KDF_INFO = "todus-relay-v1/encryption-key";

  static final byte FLAG_SYN = 0x01;
  static final byte FLAG_FIN = 0x02;
  static final byte FLAG_SYNACK = 0x01;
  static final byte FLAG_FINACK = 0x02;
  static final byte FLAG_MORE = 0x04;
  static final byte FLAG_ERROR = 0x08;

  private static final SecureRandom RANDOM = new SecureRandom();

  public interface Listener {
    void onConnectionClosed(RelayConnection connection);
  }

  final S3RelayConfig config;
  private final String uid;
  private final String host;
  private final int port;

  // Flujo local (socket unix de TDLib).
  private volatile InputStream localIn;
  private volatile OutputStream localOut;
  private volatile Runnable closeHook;

  private final byte[] secret;
  private final byte[] aesKey;

  // Estado del protocolo.
  private final long connId;
  private int seq = 0;
  private int pushN = 0;
  private final Object lock = new Object();
  private final Queue<String> pendingChains = new ArrayDeque<>();  // r64 en orden de envío
  private final Map<Integer, byte[]> reorder = new HashMap<>();     // rseq → payload
  private int rseqExpected = 0;
  private boolean finReceived;
  private String error;

  private Thread upThread, downThread;
  private final AtomicBoolean closed = new AtomicBoolean(false);
  private final AtomicBoolean finSent = new AtomicBoolean(false);
  private final AtomicLong txBytes = new AtomicLong();
  private final AtomicLong rxBytes = new AtomicLong();
  private final Listener listener;

  public RelayConnection(S3RelayConfig config, String uid, String host, int port, Listener listener) {
    this.config = config;
    this.uid = uid;
    this.host = host;
    this.port = port;
    this.listener = listener;
    byte[] idBytes = new byte[8];
    RANDOM.nextBytes(idBytes);
    long id = 0;
    for (byte b : idBytes) id = (id << 8) | (b & 0xFF);
    this.connId = id;
    this.secret = config.sharedSecret;
    this.aesKey = config.encryptionEnabled && secret != null ? deriveAesKey(secret) : null;
  }

  // ─── Nombres de objetos ───

  static String petKey(String uid, String r64) {
    return "pet_user_" + uid + "_id_" + r64 + ".bin";
  }

  static String respKey(String uid, String r64, int k) {
    return k <= 0
        ? "resp_user_" + uid + "_id_" + r64 + ".bin"
        : "resp_user_" + uid + "_id_" + r64 + "_" + k + ".bin";
  }

  static String pushKey(String uid, long conn, int n, int k) {
    return k <= 0
        ? "resp_user_" + uid + "_c" + String.format("%016x", conn) + "_push_" + String.format("%010d", n) + ".bin"
        : "resp_user_" + uid + "_c" + String.format("%016x", conn) + "_push_" + String.format("%010d", n) + "_" + k + ".bin";
  }

  static String randomId64() {
    byte[] b = new byte[32];
    RANDOM.nextBytes(b);
    return S3RelayConfig.bytesToHex(b);
  }

  // ─── Criptografía (idéntica a la generación anterior) ───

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
      if (blob == null || blob.length < NONCE_SIZE + 16) return null;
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

  /** Abre un sobre. Devuelve null si es inválido. */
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

  // ─── Codificación de paquetes ───

  private static byte[] encodePet(int seq, long conn, byte flags, byte[] targetHeader, byte[] data) {
    int dataLen = (targetHeader != null ? targetHeader.length : 0) + (data != null ? data.length : 0);
    byte[] out = new byte[PET_HEADER_SIZE + dataLen];
    System.arraycopy(MAGIC, 0, out, 0, 4);
    out[4] = flags;
    putIntBE(out, 5, seq);
    putLongBE(out, 9, conn);
    int off = PET_HEADER_SIZE;
    if (targetHeader != null) {
      System.arraycopy(targetHeader, 0, out, off, targetHeader.length);
      off += targetHeader.length;
    }
    if (data != null) {
      System.arraycopy(data, 0, out, off, data.length);
    }
    return out;
  }

  private static byte[] encodeResp(byte flags, int rseq, byte[] payload) {
    byte[] out = new byte[RESP_HEADER_SIZE + (payload != null ? payload.length : 0)];
    System.arraycopy(MAGIC, 0, out, 0, 4);
    out[4] = flags;
    putIntBE(out, 5, rseq);
    if (payload != null && payload.length > 0) {
      System.arraycopy(payload, 0, out, RESP_HEADER_SIZE, payload.length);
    }
    return out;
  }

  static void putIntBE(byte[] b, int off, int v) {
    b[off] = (byte) (v >>> 24);
    b[off + 1] = (byte) (v >>> 16);
    b[off + 2] = (byte) (v >>> 8);
    b[off + 3] = (byte) v;
  }

  static void putLongBE(byte[] b, int off, long v) {
    for (int i = 0; i < 8; i++) b[off + i] = (byte) (v >>> (56 - 8 * i));
  }

  static int getIntBE(byte[] b, int off) {
    return ((b[off] & 0xFF) << 24) | ((b[off + 1] & 0xFF) << 16) | ((b[off + 2] & 0xFF) << 8) | (b[off + 3] & 0xFF);
  }

  // ─── HTTP al bucket (keep-alive) ───

  private HttpURLConnection openConnection(String key, String method) throws IOException {
    HttpURLConnection conn = (HttpURLConnection) new URL(config.baseUrl + "/" + key).openConnection();
    conn.setConnectTimeout(config.httpTimeoutMs);
    conn.setReadTimeout(config.httpTimeoutMs);
    conn.setRequestMethod(method);
    conn.setRequestProperty("User-Agent", config.userAgent);
    return conn;
  }

  private byte[] httpGet(String key) throws IOException {
    // Devuelve el payload desellado, null si 404.
    HttpURLConnection conn = null;
    try {
      conn = openConnection(key, "GET");
      int code = conn.getResponseCode();
      if (code == 200) {
        byte[] body = readAll(conn.getInputStream());
        return open(key, body);
      }
      if (code == 404) return null;
      throw new IOException("GET " + key + " → " + code);
    } finally {
      // Sin disconnect en éxito: keep-alive reutiliza la conexión TLS.
    }
  }

  private boolean httpPut(String key, byte[] payload) {
    HttpURLConnection conn = null;
    byte[] sealed = seal(key, payload);
    try {
      conn = openConnection(key, "PUT");
      conn.setDoOutput(true);
      conn.setFixedLengthStreamingMode(sealed.length);
      OutputStream out = conn.getOutputStream();
      out.write(sealed);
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
  }

  static byte[] readAll(InputStream in) throws IOException {
    java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    int n;
    while ((n = in.read(buf)) > 0) {
      bos.write(buf, 0, n);
      if (bos.size() > (1 << 24)) break;
    }
    return bos.toByteArray();
  }

  // ─── Ciclo de vida ───

  /** Adjunta los streams del socket unix de TDLib antes de run(). */
  public void attach(InputStream in, OutputStream out, Runnable closeHook) {
    this.localIn = in;
    this.localOut = out;
    this.closeHook = closeHook;
  }

  public void run() {
    if (localIn == null || localOut == null) {
      closeInternal();
      return;
    }
    try {
      sendSyn();
    } catch (IllegalStateException e) {
      closeInternal();
      return;
    }
    downThread = Thread.currentThread();
    upThread = new Thread(this::upLoop, "relay-up-" + Long.toHexString(connId));
    upThread.setDaemon(true);
    upThread.start();
    downLoop(); // la bajada manda: termina al FIN/EOF
    closeInternal();
    try {
      upThread.join(2000);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  private void sendSyn() {
    byte[] target = new byte[1 + host.length() + 2];
    target[0] = (byte) host.length();
    System.arraycopy(host.getBytes(StandardCharsets.US_ASCII), 0, target, 1, host.length());
    target[1 + host.length()] = (byte) (port >> 8);
    target[2 + host.length()] = (byte) port;
    String r64 = randomId64();
    byte[] pet = encodePet(seq, connId, FLAG_SYN, target, null);
    seq++;
    if (!putPet(r64, pet)) {
      throw new IllegalStateException("SYN: fallo el PUT");
    }
    registerChain(r64);
  }

  private void sendFin() {
    if (finSent.getAndSet(true)) return;
    String r64 = randomId64();
    byte[] pet = encodePet(seq, connId, FLAG_FIN, null, null);
    seq++;
    putPet(r64, pet);
  }

  private boolean putPet(String r64, byte[] pet) {
    return httpPut(petKey(uid, r64), pet);
  }

  private void registerChain(String r64) {
    synchronized (lock) {
      pendingChains.add(r64);
    }
  }

  // ─── Subida: socket local → pets ───

  private void upLoop() {
    byte[] buf = new byte[config.chunkSize];
    try {
      while (!closed.get()) {
        int n = localIn.read(buf);
        if (n < 0) break; // EOF: TDLib cerró
        if (n == 0) continue;
        // Coalescencia breve: juntar lo ya disponible en un solo pet.
        while (n < buf.length && localIn.available() > 0) {
          int more = localIn.read(buf, n, buf.length - n);
          if (more <= 0) break;
          n += more;
        }
        byte[] data = Arrays.copyOf(buf, n);
        String r64 = randomId64();
        byte[] pet = encodePet(seq, connId, (byte) 0, null, data);
        seq++;
        txBytes.addAndGet(n);
        if (!putPet(r64, pet)) {
          // Reintentos del pet con el MISMO nombre (idempotente).
          boolean ok = false;
          for (int retry = 0; retry < 3 && !ok && !closed.get(); retry++) {
            sleepQuiet(60);
            ok = putPet(r64, pet);
          }
          if (!ok) {
            closeInternal();
            return;
          }
        }
        registerChain(r64);
      }
    } catch (IOException ignored) {
    }
    sendFin();
  }

  // ─── Bajada: cadenas resp/push → socket local ───

  private void downLoop() {
    int pollInterval = config.pollIntervalMs;
    while (!closed.get()) {
      String current;
      synchronized (lock) {
        current = pendingChains.peek();
      }
      if (current != null) {
        int k = 0;
        long start = System.currentTimeMillis();
        boolean chainDone = false;
        while (!closed.get()) {
          byte[] raw;
          try {
            raw = httpGet(respKey(uid, current, k));
          } catch (IOException e) {
            raw = null; // error de red: reintentar
          }
          if (raw == null) {
            if (System.currentTimeMillis() - start > config.connectTimeoutMs) {
              fail("timeout esperando resp del pet");
              return;
            }
            sleepQuiet(pollInterval);
            pollInterval = nextBackoff(pollInterval);
            continue;
          }
          if (raw.length < RESP_HEADER_SIZE || !Arrays.equals(raw, 0, 4, MAGIC, 0, 4)) {
            fail("resp inválida");
            return;
          }
          byte flags = raw[4];
          int rseq = getIntBE(raw, 5);
          byte[] payload = Arrays.copyOfRange(raw, RESP_HEADER_SIZE, raw.length);
          if ((flags & FLAG_ERROR) != 0) {
            fail("servidor: " + new String(payload, StandardCharsets.UTF_8));
            return;
          }
          applyChunk(flags, rseq, payload);
          if ((flags & FLAG_MORE) == 0) {
            chainDone = true;
            break;
          }
          k++;
          pollInterval = config.pollIntervalMs; // siguiente chunk: rápido
        }
        if (!chainDone) return;
        synchronized (lock) {
          pendingChains.poll();
        }
        pollInterval = config.pollIntervalMs;
        continue;
      }
      // Reposo: polling del canal push.
      byte[] raw;
      try {
        raw = httpGet(pushKey(uid, connId, pushN, 0));
      } catch (IOException e) {
        raw = null;
      }
      if (raw != null) {
        if (raw.length >= RESP_HEADER_SIZE && Arrays.equals(raw, 0, 4, MAGIC, 0, 4)) {
          byte flags = raw[4];
          int rseq = getIntBE(raw, 5);
          byte[] payload = Arrays.copyOfRange(raw, RESP_HEADER_SIZE, raw.length);
          if ((flags & FLAG_ERROR) != 0) {
            fail("servidor: error en push");
            return;
          }
          applyChunk(flags, rseq, payload);
          if ((flags & FLAG_MORE) != 0) {
            int k = 1;
            while (!closed.get()) {
              byte[] more;
              try {
                more = httpGet(pushKey(uid, connId, pushN, k));
              } catch (IOException e) {
                more = null;
              }
              if (more != null && more.length >= RESP_HEADER_SIZE) {
                byte f2 = more[4];
                int r2 = getIntBE(more, 5);
                applyChunk(f2, r2, Arrays.copyOfRange(more, RESP_HEADER_SIZE, more.length));
                if ((f2 & FLAG_MORE) == 0) break;
                k++;
              } else {
                sleepQuiet(25);
              }
            }
          }
          pushN++;
          continue;
        }
      }
      sleepQuiet(config.pushPollIntervalMs);
    }
  }

  /** Reordena por rseq y entrega al stream local en orden. */
  private void applyChunk(byte flags, int rseq, byte[] payload) {
    if ((flags & FLAG_FINACK) != 0) {
      synchronized (lock) {
        finReceived = true;
      }
    }
    boolean deliver = false;
    synchronized (lock) {
      if (rseq >= rseqExpected) {
        reorder.put(rseq, payload != null ? payload : new byte[0]);
      }
      if (reorder.containsKey(rseqExpected)) {
        deliver = true;
      }
    }
    if (!deliver) return;
    // Entregar en orden fuera del lock (escritura al socket local).
    while (true) {
      byte[] data;
      synchronized (lock) {
        data = reorder.remove(rseqExpected);
        if (data == null) break;
        rseqExpected++;
      }
      if (data.length == 0) continue;
      try {
        localOut.write(data);
        localOut.flush();
        rxBytes.addAndGet(data.length);
      } catch (IOException e) {
        closeInternal();
        return;
      }
    }
    if (finReceived) {
      closeInternal();
    }
  }

  private void fail(String message) {
    synchronized (lock) {
      error = message;
    }
    closeInternal();
  }

  public String error() {
    synchronized (lock) {
      return error;
    }
  }

  private int nextBackoff(int cur) {
    int next = cur + cur / 3;
    return Math.min(next, config.pollMaxIntervalMs);
  }

  // ─── Cierre ───

  public void close() {
    closeInternal();
  }

  private void closeInternal() {
    if (closed.getAndSet(true)) return;
    sendFin();
    try {
      if (localIn != null) localIn.close();
    } catch (IOException ignored) { }
    try {
      if (localOut != null) localOut.close();
    } catch (IOException ignored) { }
    if (closeHook != null) {
      try {
        closeHook.run();
      } catch (Throwable ignored) { }
    }
    synchronized (lock) {
      lock.notifyAll();
    }
    if (listener != null) {
      listener.onConnectionClosed(this);
    }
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

  static void sleepQuiet(long ms) {
    if (ms <= 0) return;
    try {
      Thread.sleep(ms);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }
}
