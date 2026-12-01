package dev.chanhne.qrlogin.flow;

import dev.chanhne.qrlogin.api.PasskeyLoginEvent;
import dev.chanhne.qrlogin.api.PasskeyRegisterEvent;
import dev.chanhne.qrlogin.audit.Audit;
import dev.chanhne.qrlogin.bridge.AuthBridge;
import dev.chanhne.qrlogin.compat.ChatLinks;
import dev.chanhne.qrlogin.compat.Compat;
import dev.chanhne.qrlogin.compat.FloodgateHook;
import dev.chanhne.qrlogin.config.Messages;
import dev.chanhne.qrlogin.config.Settings;
import dev.chanhne.qrlogin.passkey.PasskeyService;
import dev.chanhne.qrlogin.passkey.StoreException;
import dev.chanhne.qrlogin.qrmap.QrMapService;
import dev.chanhne.qrlogin.session.AuthSession;
import dev.chanhne.qrlogin.session.LoginCoordinator;
import dev.chanhne.qrlogin.session.PlayerGateway;
import dev.chanhne.qrlogin.session.SessionManager;
import dev.chanhne.qrlogin.session.WebHandler;

import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;

/**
 * Bukkit glue around {@link LoginCoordinator}: shows the QR, tells the player, watches the session.
 * Methods taking a Player run on that player's own thread (Folia); database work runs on a private
 * single thread and hops back; the web threads call the PlayerGateway methods.
 */
public final class LoginFlow implements PlayerGateway {

    static final String REQUIRE_PERMISSION = "qrlogin.require";
    private static final long WATCH_INTERVAL_TICKS = 10L;
    private static final long REMIND_INTERVAL_TICKS = 100L;
    private static final int REMIND_MAX_TRIES = 60;
    private static final long GATEWAY_TIMEOUT_SECONDS = 3L;

    private final JavaPlugin plugin;
    private final Settings settings;
    private final Messages msg;
    private final QrMapService qrMaps;
    private final AuthBridge bridge;
    private final PasskeyService passkeys;
    private final SessionManager sessions = new SessionManager();
    private final LoginCoordinator coordinator;
    private final Map<UUID, AuthSession> pending = new ConcurrentHashMap<UUID, AuthSession>();
    private final ExecutorService db = Executors.newSingleThreadExecutor(new ThreadFactory() {
        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "QrLogin-DB");
            t.setDaemon(true);
            return t;
        }
    });

    public LoginFlow(JavaPlugin plugin, Settings settings, Messages msg, QrMapService qrMaps, AuthBridge bridge,
                     PasskeyService passkeys, Audit audit) {
        this.plugin = plugin;
        this.settings = settings;
        this.msg = msg;
        this.qrMaps = qrMaps;
        this.bridge = bridge;
        this.passkeys = passkeys;
        this.coordinator = new LoginCoordinator(passkeys, sessions, this, settings.ttlMillis, audit);
    }

    public WebHandler webHandler() {
        return coordinator;
    }

    public void shutdown() {
        db.shutdownNow();
    }

    // -------------------------------------------------------------- join / quit

    /** Players with a passkey get a QR; staff who must have one get a reminder after they log in. */
    public void onJoin(final Player player) {
        final UUID id = player.getUniqueId();
        if (FloodgateHook.isBedrock(id)) {
            return;
        }
        final boolean required = player.hasPermission(REQUIRE_PERMISSION);
        if (!settings.loginOnJoin && !required) {
            return;
        }
        runDb(new Runnable() {
            @Override
            public void run() {
                boolean has = passkeys.hasPasskey(id);
                if (has && settings.loginOnJoin) {
                    later(player, new Runnable() {
                        @Override
                        public void run() {
                            beginLogin(player);
                        }
                    }, 20L);
                } else if (!has && required) {
                    later(player, new Runnable() {
                        @Override
                        public void run() {
                            remindWhenLoggedIn(player, 0);
                        }
                    }, REMIND_INTERVAL_TICKS);
                }
            }
        });
    }

    public void onQuit(Player player) {
        pending.remove(player.getUniqueId());
        sessions.invalidatePlayer(player.getUniqueId());
    }

    /** Player thread: waits (up to 5 minutes) for the player to log in, then asks for a passkey. */
    private void remindWhenLoggedIn(final Player player, final int tries) {
        if (!player.isOnline()) {
            return;
        }
        if (bridge.isAuthenticated(player)) {
            player.sendMessage(msg.get("register-required"));
        } else if (tries < REMIND_MAX_TRIES) {
            later(player, new Runnable() {
                @Override
                public void run() {
                    remindWhenLoggedIn(player, tries + 1);
                }
            }, REMIND_INTERVAL_TICKS);
        }
    }

    // ------------------------------------------------------------------- login

    /** /qrlogin */
    public void loginCommand(final Player player) {
        if (FloodgateHook.isBedrock(player.getUniqueId())) {
            player.sendMessage(msg.get("bedrock-unsupported"));
            return;
        }
        if (bridge.isAuthenticated(player)) {
            player.sendMessage(msg.get("already-logged-in"));
            return;
        }
        final UUID id = player.getUniqueId();
        runDb(new Runnable() {
            @Override
            public void run() {
                final boolean has = passkeys.hasPasskey(id);
                later(player, new Runnable() {
                    @Override
                    public void run() {
                        if (has) {
                            beginLogin(player);
                        } else {
                            player.sendMessage(msg.get("no-passkey"));
                        }
                    }
                }, 1L);
            }
        });
    }

    /** Player thread. The caller checked that the account has a passkey. */
    private void beginLogin(Player player) {
        if (!player.isOnline() || bridge.isAuthenticated(player)) {
            return;
        }
        AuthSession s = coordinator.openLoginSession(player.getUniqueId(), player.getName());
        show(player, s, "login-scan");
    }

    // ------------------------------------------------------------ registration

    /** /passkey register */
    public void registerCommand(final Player player) {
        if (FloodgateHook.isBedrock(player.getUniqueId())) {
            player.sendMessage(msg.get("bedrock-unsupported"));
            return;
        }
        if (!bridge.isAuthenticated(player)) {
            player.sendMessage(msg.get("need-login"));
            return;
        }
        final UUID id = player.getUniqueId();
        runDb(new Runnable() {
            @Override
            public void run() {
                final boolean full = passkeys.countFor(id) >= PasskeyService.MAX_CREDENTIALS_PER_ACCOUNT;
                later(player, new Runnable() {
                    @Override
                    public void run() {
                        if (full) {
                            player.sendMessage(msg.get("limit"));
                        } else if (!player.isOnline() || !bridge.isAuthenticated(player)) {
                            player.sendMessage(msg.get("need-login"));
                        } else {
                            show(player, coordinator.openRegisterSession(id, player.getName()), "register-scan");
                        }
                    }
                }, 1L);
            }
        });
    }

    // ----------------------------------------------------------- showing the QR

    /** Player thread: draws the QR, tells the player, offers a clickable link, and watches the session. */
    private void show(Player player, AuthSession s, String msgKey) {
        String url = settings.publicUrl + "/s/" + s.token;
        if (!qrMaps.show(player, url)) {
            sessions.invalidate(s);
            player.sendMessage(msg.get("qr-failed"));
            return;
        }
        pending.put(player.getUniqueId(), s);
        player.sendMessage(msg.get(msgKey, "code", s.code, "seconds", String.valueOf(settings.ttlSeconds())));
        if (settings.chatLink) {
            sendLink(player, url);
        }
        watch(player, s);
    }

    private void sendLink(Player player, String url) {
        String text = msg.get("link-hint");
        try {
            ChatLinks.send(player, text, url);
        } catch (LinkageError | RuntimeException e) {
            player.sendMessage(text + " " + url); // no Spigot chat API: plain text
        }
    }

    private void watch(final Player player, final AuthSession s) {
        later(player, new Runnable() {
            @Override
            public void run() {
                UUID id = player.getUniqueId();
                if (pending.get(id) != s) {
                    return; // finished, replaced or cleaned up
                }
                if (!player.isOnline()) {
                    pending.remove(id, s);
                    sessions.invalidate(s);
                    return;
                }
                if (s.isExpired()) {
                    pending.remove(id, s);
                    qrMaps.hide(player);
                    player.sendMessage(msg.get("expired"));
                    return;
                }
                if (s.type == AuthSession.Type.LOGIN && bridge.isAuthenticated(player)) {
                    pending.remove(id, s); // logged in with the password meanwhile
                    sessions.invalidate(s);
                    qrMaps.hide(player);
                    return;
                }
                watch(player, s);
            }
        }, WATCH_INTERVAL_TICKS);
    }

    // -------------------------------------------------- PlayerGateway (web threads)

    @Override
    public boolean isLoggedIn(UUID uuid) {
        final Player player = Bukkit.getPlayer(uuid);
        if (player == null) {
            return false;
        }
        Boolean v = onPlayerThread(player, new Callable<Boolean>() {
            @Override
            public Boolean call() {
                return bridge.isAuthenticated(player);
            }
        });
        return Boolean.TRUE.equals(v); // timeout or error counts as "not logged in"
    }

    @Override
    public void completeLogin(UUID uuid) {
        final Player player = Bukkit.getPlayer(uuid);
        if (player == null) {
            return;
        }
        later(player, new Runnable() {
            @Override
            public void run() {
                pending.remove(player.getUniqueId());
                qrMaps.hide(player);
                if (!bridge.isAuthenticated(player)) {
                    bridge.forceLogin(player);
                }
                player.sendMessage(msg.get("login-success"));
                Bukkit.getPluginManager().callEvent(new PasskeyLoginEvent(player));
            }
        }, 1L);
    }

    @Override
    public void completeRegistration(UUID uuid, final String label) {
        final Player player = Bukkit.getPlayer(uuid);
        if (player == null) {
            return;
        }
        later(player, new Runnable() {
            @Override
            public void run() {
                pending.remove(player.getUniqueId());
                qrMaps.hide(player);
                player.sendMessage(msg.get("register-success"));
                Bukkit.getPluginManager().callEvent(new PasskeyRegisterEvent(player, label));
            }
        }, 1L);
    }

    // ------------------------------------------------------ pending QR (staff)

    /** A QR login or registration that is waiting for the phone. */
    public static final class PendingInfo {
        public final UUID uuid;
        public final String playerName;
        public final AuthSession.Type type;
        public final long secondsLeft;

        PendingInfo(AuthSession s) {
            this.uuid = s.uuid;
            this.playerName = s.playerName;
            this.type = s.type;
            this.secondsLeft = Math.max(0L, (s.expiresAt - System.currentTimeMillis()) / 1000L);
        }
    }

    /** Pending QRs, the ones expiring first on top. Safe to call from any thread. */
    public List<PendingInfo> pendingSessions() {
        List<PendingInfo> out = new ArrayList<PendingInfo>();
        for (AuthSession s : pending.values()) {
            if (!s.isExpired()) {
                out.add(new PendingInfo(s));
            }
        }
        Collections.sort(out, new Comparator<PendingInfo>() {
            @Override
            public int compare(PendingInfo a, PendingInfo b) {
                return Long.compare(a.secondsLeft, b.secondsLeft);
            }
        });
        return out;
    }

    /** The pending QR of this player, or null. */
    public PendingInfo pendingFor(UUID uuid) {
        AuthSession s = pending.get(uuid);
        return s == null || s.isExpired() ? null : new PendingInfo(s);
    }

    /** Cancels the player's pending QR and takes the map away. @return false if there was none */
    public boolean cancelPending(UUID uuid) {
        AuthSession s = pending.remove(uuid);
        sessions.invalidatePlayer(uuid);
        final Player player = Bukkit.getPlayer(uuid);
        if (player != null) {
            later(player, new Runnable() {
                @Override
                public void run() {
                    qrMaps.hide(player);
                }
            }, 1L);
        }
        return s != null;
    }

    // ------------------------------------------------------------------ helpers

    /** Runs on the player's own thread after {@code ticks}. */
    public void later(Player player, Runnable task, long ticks) {
        Compat.runLaterForPlayer(plugin, player, task, ticks);
    }

    /** Runs database work on the private DB thread; failures are logged, never thrown. */
    public void runDb(final Runnable task) {
        try {
            db.execute(new Runnable() {
                @Override
                public void run() {
                    try {
                        task.run();
                    } catch (StoreException e) {
                        plugin.getLogger().log(Level.SEVERE, "Passkey database error", e);
                    } catch (RuntimeException e) {
                        plugin.getLogger().log(Level.SEVERE, "QrLogin task failed", e);
                    }
                }
            });
        } catch (RejectedExecutionException ignored) {
            // shutting down
        }
    }

    /** Runs {@code call} on the player's thread and waits briefly. Null on timeout or failure. */
    private <T> T onPlayerThread(Player player, final Callable<T> call) {
        final CompletableFuture<T> future = new CompletableFuture<T>();
        try {
            Compat.runLaterForPlayer(plugin, player, new Runnable() {
                @Override
                public void run() {
                    try {
                        future.complete(call.call());
                    } catch (Throwable t) {
                        future.completeExceptionally(t);
                    }
                }
            }, 1L);
            return future.get(GATEWAY_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (Exception e) {
            return null;
        }
    }
}
