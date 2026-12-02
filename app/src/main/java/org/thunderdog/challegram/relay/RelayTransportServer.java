/*
 * Telegram Relay — transporte nativo de TDLib.
 *
 * Sirve el socket unix ABSTRACTO "\0relay_transport". TDLib parcheado
 * conecta aquí cuando su proxy está marcado con el usuario
 * "relay-native": tras el handshake propio del relay
 *
 *     [hostLen u8][host][port u16 BE]  →  ACK 0x01
 *
 * el flujo es MTProto puro, sin ningún protocolo de proxy intermedio
 * (no hay SOCKS5: se eliminó por completo). Cada conexión se transporta
 * como una conexión TRP (RelayConnection) sobre el bucket S3:
 * pet_user_<uid>_id_<r64>.bin → resp_user_<uid>_id_<r64>[_k].bin.
 */
package org.thunderdog.challegram.relay;

import android.net.LocalServerSocket;
import android.net.LocalSocket;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.atomic.AtomicInteger;

public final class RelayTransportServer {
  /** Nombre del socket unix abstracto: debe coincidir con el de TDLib. */
  static final String SOCKET_NAME = "relay_transport";

  private final S3RelayConfig config;
  private final AtomicInteger activeConnections = new AtomicInteger();
  private volatile LocalServerSocket serverSocket;
  private volatile boolean running;
  private volatile String uid;
  private Thread acceptThread;

  public RelayTransportServer(S3RelayConfig config) {
    this.config = config;
    this.uid = config.defaultUserId;
  }

  /** Identidad con la que se nombran los objetos del bucket. */
  public synchronized void setUserId(String uid) {
    if (uid != null && !uid.trim().isEmpty()) {
      this.uid = uid.trim();
    }
  }

  public String userId() {
    String u = uid;
    return u != null ? u : "";
  }

  /** Arranca el servidor. Idempotente. */
  public synchronized void start() throws IOException {
    if (running) {
      return;
    }
    serverSocket = new LocalServerSocket(SOCKET_NAME);
    running = true;
    acceptThread = new Thread(this::acceptLoop, "relay-transport-accept");
    acceptThread.setDaemon(true);
    acceptThread.start();
  }

  public synchronized void stop() {
    running = false;
    if (serverSocket != null) {
      try {
        serverSocket.close();
      } catch (IOException ignored) { }
      serverSocket = null;
    }
  }

  public boolean isRunning() {
    return running;
  }

  public int activeConnections() {
    return activeConnections.get();
  }

  private void acceptLoop() {
    while (running) {
      try {
        LocalSocket client = serverSocket.accept();
        if (activeConnections.get() >= config.maxConnections) {
          try {
            client.close();
          } catch (IOException ignored) { }
          continue;
        }
        Thread t = new Thread(() -> handleConnection(client), "relay-transport-" + client.hashCode());
        t.setDaemon(true);
        t.start();
      } catch (IOException e) {
        if (running) {
          RelayConnection.sleepQuiet(100);
        }
      }
    }
  }

  private void handleConnection(LocalSocket client) {
    activeConnections.incrementAndGet();
    try {
      InputStream in = client.getInputStream();
      OutputStream out = client.getOutputStream();

      // Handshake nativo del relay (es lo que TDLib envía tras conectar):
      // [hostLen u8][host ASCII][port u16 BE] → ACK 1 byte.
      int hostLen = in.read();
      if (hostLen <= 0 || hostLen > 255) {
        out.write(0x00);
        out.flush();
        return;
      }
      byte[] hostBuf = new byte[hostLen];
      readFully(in, hostBuf);
      int portHi = in.read();
      int portLo = in.read();
      if (portHi < 0 || portLo < 0) {
        return;
      }
      int port = (portHi << 8) | portLo;
      String host = new String(hostBuf, java.nio.charset.StandardCharsets.US_ASCII);

      // ACK: conexión virtual TRP creada.
      out.write(0x01);
      out.flush();

      RelayConnection connection = new RelayConnection(
          config, userId(), host, port,
          c -> { try { client.close(); } catch (IOException ignored) { } });
      connection.attach(in, out, () -> closeQuietly(client));
      connection.run(); // SYN + bombeo hasta que el túnel termine
    } catch (IOException ignored) {
    } finally {
      activeConnections.decrementAndGet();
      closeQuietly(client);
    }
  }

  private static void closeQuietly(LocalSocket socket) {
    try {
      socket.close();
    } catch (IOException ignored) { }
  }

  private static void readFully(InputStream in, byte[] buf) throws IOException {
    int off = 0;
    while (off < buf.length) {
      int n = in.read(buf, off, buf.length - off);
      if (n < 0) throw new IOException("eof");
      off += n;
    }
  }
}
