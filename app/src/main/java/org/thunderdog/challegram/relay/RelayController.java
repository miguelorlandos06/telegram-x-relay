/*
 * Telegram Relay — controlador del transporte.
 * Arranca el servidor SOCKS5 embebido al inicio de la app y expone el
 * proxy TDLib interno. TDLib usa este proxy invisible como su transporte
 * nativo: todo el tráfico MTProto viaja encapsulado en peticiones S3.
 */
package org.thunderdog.challegram.relay;

import android.content.Context;
import android.content.res.AssetManager;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicReference;
import org.drinkless.tdlib.TdApi;

public final class RelayController {
  private static final String ASSET_PATH = "relay/relay_config.json";
  private static final String OVERRIDE_FILE = "relay_config.json";

  private static final AtomicReference<RelayController> INSTANCE = new AtomicReference<>();

  private final S3RelayConfig config;
  private volatile Socks5RelayServer server;
  private volatile boolean started;

  private RelayController(S3RelayConfig config) {
    this.config = config;
  }

  /** Arranca el controlador. Idempotente. Devuelve true si está operativo. */
  public static boolean start(Context context) {
    RelayController controller = INSTANCE.get();
    if (controller != null && controller.isUsable()) {
      return true;
    }
    try {
      S3RelayConfig config = loadConfig(context);
      if (config == null || config.sharedSecret == null) {
        return false;
      }
      controller = new RelayController(config);
      controller.startInternal();
      INSTANCE.set(controller);
      return true;
    } catch (Throwable t) {
      return false;
    }
  }

  private void startInternal() {
    if (started) {
      return;
    }
    synchronized (this) {
      if (started) {
        return;
      }
      try {
        server = new Socks5RelayServer(config);
        server.start();
        started = true;
      } catch (Exception ignored) {
        server = null;
      }
    }
  }

  /**
   * Carga la configuración: primero el fichero de override en el
   * almacenamiento privado de la app, luego el asset empaquetado.
   */
  private static S3RelayConfig loadConfig(Context context) {
    try {
      File override = new File(context.getFilesDir(), OVERRIDE_FILE);
      if (override.isFile()) {
        try (FileInputStream in = new FileInputStream(override)) {
          S3RelayConfig config = S3RelayConfig.fromJson(S3RelayConfig.readFully(in));
          if (config != null) return config;
        }
      }
      AssetManager assets = context.getAssets();
      try (InputStream in = assets.open(ASSET_PATH)) {
        return S3RelayConfig.fromJson(S3RelayConfig.readFully(in));
      }
    } catch (Exception ignored) {
      return null;
    }
    return null;
  }

  /** ¿Está operativo el transporte relay? */
  public static boolean isUsable() {
    RelayController controller = INSTANCE.get();
    return controller != null && controller.isRunning();
  }

  public boolean isRunning() {
    Socks5RelayServer s = server;
    return started && s != null && s.isRunning();
  }

  /** Proxy TDLib apuntando al SOCKS5 local embebido. */
  public static TdApi.Proxy tdProxy() {
    RelayController controller = INSTANCE.get();
    if (controller == null || !controller.isRunning()) {
      return null;
    }
    return new TdApi.Proxy(
        "127.0.0.1",
        controller.server.port(),
        new TdApi.ProxyTypeSocks5()
    );
  }

  public static RelayController instance() {
    return INSTANCE.get();
  }

  public S3RelayConfig config() {
    return config;
  }

  public int port() {
    Socks5RelayServer s = server;
    return s != null ? s.port() : -1;
  }
}
