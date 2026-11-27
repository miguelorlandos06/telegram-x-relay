/*
 * Telegram Relay — servidor SOCKS5 local embebido.
 * Escucha solo en 127.0.0.1 y tunela cada CONNECT a través del bucket S3
 * (S3RelaySession). Para TDLib esta es su conexión directa al servidor:
 * no hay ningún proxy configurable por el usuario en juego.
 * Java puro: sin dependencias de Android.
 */
package org.thunderdog.challegram.relay;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicInteger;

public final class Socks5RelayServer {
  private final S3RelayConfig config;
  private final AtomicInteger activeSessions = new AtomicInteger();
  private volatile ServerSocket serverSocket;
  private volatile int boundPort = -1;
  private volatile boolean running;
  private Thread acceptThread;

  public Socks5RelayServer(S3RelayConfig config) {
    this.config = config;
  }

  /** Arranca el servidor en un puerto efímero de loopback. Devuelve el puerto. */
  public synchronized int start() throws IOException {
    if (running) {
      return boundPort;
    }
    serverSocket = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
    boundPort = serverSocket.getLocalPort();
    running = true;
    acceptThread = new Thread(this::acceptLoop, "relay-socks5-accept");
    acceptThread.setDaemon(true);
    acceptThread.start();
    return boundPort;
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

  public int port() {
    return boundPort;
  }

  public boolean isRunning() {
    return running;
  }

  public int activeSessions() {
    return activeSessions.get();
  }

  private void acceptLoop() {
    while (running) {
      try {
        Socket client = serverSocket.accept();
        if (activeSessions.get() >= config.maxSessions) {
          try { client.close(); } catch (IOException ignored) { }
          continue;
        }
        Thread t = new Thread(() -> handleClient(client), "relay-socks5-" + client.getPort());
        t.setDaemon(true);
        t.start();
      } catch (IOException e) {
        if (running) {
          S3RelaySession.sleepQuiet(100);
        }
      }
    }
  }

  private void handleClient(Socket client) {
    activeSessions.incrementAndGet();
    try {
      client.setTcpNoDelay(true);
      InputStream in = client.getInputStream();
      OutputStream out = client.getOutputStream();

      // 1) Saludo SOCKS5: VER NMETHODS METHODS...
      int ver = in.read();
      if (ver != 5) return;
      int nMethods = in.read();
      if (nMethods <= 0 || nMethods > 255) return;
      byte[] methods = new byte[nMethods];
      readFully(in, methods);
      boolean noAuth = false;
      for (byte m : methods) {
        if (m == 0) { noAuth = true; break; }
      }
      if (!noAuth) {
        out.write(new byte[]{5, (byte) 0xFF});
        out.flush();
        return;
      }
      out.write(new byte[]{5, 0});
      out.flush();

      // 2) Petición: VER CMD RSV ATYP ADDR PORT
      int rVer = in.read();
      if (rVer != 5) return;
      int cmd = in.read();
      in.read(); // RSV
      int atyp = in.read();
      String host;
      if (atyp == 1) {
        byte[] addr = new byte[4];
        readFully(in, addr);
        host = (addr[0] & 0xFF) + "." + (addr[1] & 0xFF) + "." + (addr[2] & 0xFF) + "." + (addr[3] & 0xFF);
      } else if (atyp == 3) {
        int len = in.read();
        if (len <= 0) return;
        byte[] addr = new byte[len];
        readFully(in, addr);
        host = new String(addr, java.nio.charset.StandardCharsets.US_ASCII);
      } else if (atyp == 4) {
        byte[] addr = new byte[16];
        readFully(in, addr);
        host = ipv6ToString(addr);
      } else {
        replyFailure(out);
        return;
      }
      int portHi = in.read();
      int portLo = in.read();
      if (portHi < 0 || portLo < 0) return;
      int targetPort = (portHi << 8) | portLo;

      if (cmd != 1) { // solo CONNECT
        replyFailure(out);
        return;
      }

      // 3) Tunelizar a través del bucket S3.
      final Socket sock = client;
      S3RelaySession realSession = new S3RelaySession(config, host, targetPort, new S3RelaySession.SocketSupplier() {
        @Override
        public Socket open() {
          return sock;
        }
      }, null);

      // Responder éxito inmediatamente: la sesión run() bloqueará hasta ready.
      out.write(new byte[]{5, 0, 0, 1, 0, 0, 0, 0, 0, 0});
      out.flush();

      realSession.run(); // registra, espera ready y bombea datos hasta cerrar
    } catch (IOException ignored) {
    } finally {
      activeSessions.decrementAndGet();
      try { client.close(); } catch (IOException ignored) { }
    }
  }

  private static void replyFailure(OutputStream out) throws IOException {
    out.write(new byte[]{5, 1, 0, 1, 0, 0, 0, 0, 0, 0});
    out.flush();
  }

  private static void readFully(InputStream in, byte[] buf) throws IOException {
    int off = 0;
    while (off < buf.length) {
      int n = in.read(buf, off, buf.length - off);
      if (n < 0) throw new IOException("eof");
      off += n;
    }
  }

  private static String ipv6ToString(byte[] a) {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < 16; i += 2) {
      if (i > 0) sb.append(':');
      sb.append(String.format("%x", ((a[i] & 0xFF) << 8) | (a[i + 1] & 0xFF)));
    }
    return sb.toString();
  }
}
