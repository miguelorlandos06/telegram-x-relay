/*
 * Telegram Relay — controlador del transporte nativo.
 *
 * Arranca el RelayTransportServer (socket unix abstracto
 * "\0relay_transport") al inicio de la app y expone el proxy marcador que
 * TDLib parcheado interpreta como "usar el relay como transporte
 * nativo". El protocolo SOCKS5 se eliminó por completo: para TDLib es su
 * conexión directa al servidor, tunelada por el bucket S3.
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
  private static final String UID_FILE = "relay_user_id";

  /** Usuario marcador del proxy: TDLib parcheado lo enruta al relay nativo. */
  public static final String NATIVE_MARKER = "relay-native";

  private static final AtomicReference<RelayController> INSTANCE = new AtomicReference<>();

  private final S3RelayConfig config;
  private volatile RelayTransportServer server;
  private volatile boolean started;

  private RelayController(S3RelayConfig config, Context context) {
    this.config = config;
    this.context = context.getApplicationContext();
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
      controller = new RelayController(config, context);
      controller.startInternal();
      INSTANCE.set(controller);
      return controller.isRunning();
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
        server = new RelayTransportServer(config);
        server.setUserId(persistedUid(context));
        server.start();
        started = true;
      } catch (Exception ignored) {
        server = null;
      }
    }
  }

  /**
   * Identidad para nombrar los objetos del bucket: el id del usuario real
   * de Telegram en cuanto se conoce (pet_user_<uid>_id_…). Antes de la
   * primera autorización se usa un id de instalación persistente.
   */
  public static void onTelegramUserIdKnown(long telegramUserId) {
    if (telegramUserId == 0) {
      return;
    }
    RelayController controller = INSTANCE.get();
    if (controller == null || controller.server == null) {
      return;
    }
    String uid = Long.toString(telegramUserId);
    if (uid.equals(controller.server.userId())) {
      return;
    }
    controller.server.setUserId(uid);
    if (controller.context != null) {
      writePersistedUid(controller.context, uid);
    }
  }

  private final Context context;

  private static String persistedUid(Context context) {
    try {
      File f = new File(context.getFilesDir(), UID_FILE);
      if (f.isFile()) {
        try (FileInputStream in = new FileInputStream(f)) {
          String v = S3RelayConfig.readFully(in).trim();
          if (!v.isEmpty()) {
            return v;
          }
        }
      }
    } catch (Exception ignored) { }
    // id de instalación estable (parece un id de Telegram)
    long installId = 100000000L + (System.currentTimeMillis() % 900000000L);
    String uid = Long.toString(installId);
    writePersistedUid(context, uid);
    return uid;
  }

  private static void writePersistedUid(Context context, String uid) {
    try {
      File f = new File(context.getFilesDir(), UID_FILE);
      java.io.FileOutputStream out = new java.io.FileOutputStream(f);
      out.write(uid.getBytes(java.nio.charset.StandardCharsets.UTF_8));
      out.close();
    } catch (Exception ignored) { }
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
  }

  /** ¿Está operativo el transporte relay? */
  public static boolean isUsable() {
    RelayController controller = INSTANCE.get();
    return controller != null && controller.isRunning();
  }

  public boolean isRunning() {
    RelayTransportServer s = server;
    return started && s != null && s.isRunning();
  }

  /**
   * Proxy marcador para TDLib: el host/puerto son irrelevantes (localhost:9
   * nunca se abre); el usuario "relay-native" activa el transporte nativo
   * del parche de TDLib (socket unix abstracto + handshake propio).
   */
  public static TdApi.Proxy tdProxy() {
    RelayController controller = INSTANCE.get();
    if (controller == null || !controller.isRunning()) {
      return null;
    }
    return new TdApi.Proxy(
        "localhost",
        9,
        new TdApi.ProxyTypeSocks5(NATIVE_MARKER, "")
    );
  }

  public static RelayController instance() {
    return INSTANCE.get();
  }

  public S3RelayConfig config() {
    return config;
  }
}
