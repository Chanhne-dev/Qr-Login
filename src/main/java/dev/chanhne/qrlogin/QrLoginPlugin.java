package dev.chanhne.qrlogin;

import dev.chanhne.qrlogin.api.QrLoginAPI;
import dev.chanhne.qrlogin.audit.AuditLog;
import dev.chanhne.qrlogin.bridge.AuthBridge;
import dev.chanhne.qrlogin.bridge.AuthBridges;
import dev.chanhne.qrlogin.command.AdminCommands;
import dev.chanhne.qrlogin.command.DoctorCommand;
import dev.chanhne.qrlogin.command.HelpCommand;
import dev.chanhne.qrlogin.command.PasskeyCommands;
import dev.chanhne.qrlogin.command.TabSuggestions;
import dev.chanhne.qrlogin.compat.Compat;
import dev.chanhne.qrlogin.config.Messages;
import dev.chanhne.qrlogin.config.Settings;
import dev.chanhne.qrlogin.diag.SelfCheck;
import dev.chanhne.qrlogin.flow.FlowListener;
import dev.chanhne.qrlogin.flow.LoginFlow;
import dev.chanhne.qrlogin.passkey.PasskeyService;
import dev.chanhne.qrlogin.passkey.SqlCredentialStore;
import dev.chanhne.qrlogin.passkey.StoreException;
import dev.chanhne.qrlogin.qrmap.QrMapListener;
import dev.chanhne.qrlogin.qrmap.QrMapService;
import dev.chanhne.qrlogin.qrmap.SwapHandListener;
import dev.chanhne.qrlogin.web.AuthWebServer;

import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class QrLoginPlugin extends JavaPlugin {

    private static final String ADMIN_PERMISSION = "qrlogin.admin";
    private static final String ALERT_PERMISSION = "qrlogin.alerts";

    private Settings settings;
    private Messages messages;
    private QrMapService qrMaps;
    private AuthBridge bridge;
    private SqlCredentialStore store;
    private AuditLog audit;
    private LoginFlow flow;
    private PasskeyCommands commands;
    private AdminCommands adminCommands;
    private AuthWebServer web;

    @Override
    public void onEnable() {
        if (Compat.MAP_TYPE == null) {
            getLogger().severe("Cannot resolve the map item on this server version; disabling.");
            getServer().getPluginManager().disablePlugin(this);
            return;
        }
        saveDefaultConfig();
        settings = new Settings(getConfig(), getDataFolder());
        messages = new Messages(this);
        qrMaps = new QrMapService(this);
        getServer().getPluginManager().registerEvents(new QrMapListener(qrMaps), this);
        if (Compat.classExists("org.bukkit.event.player.PlayerSwapHandItemsEvent")) {
            getServer().getPluginManager().registerEvents(new SwapHandListener(qrMaps), this);
        }

        if (!settings.isConfigured()) {
            getLogger().warning("web.public-url: " + settings.configProblem()
                    + ". QR login stays disabled until it is fixed (run /qrlogin doctor).");
            return;
        }
        bridge = AuthBridges.detect();
        if (bridge == null) {
            getLogger().severe("No supported login plugin found (AuthMe). QR login stays disabled: "
                    + "passkeys can only be added by players who logged in with an existing login plugin.");
            return;
        }
        try {
            store = settings.isMysql()
                    ? new SqlCredentialStore(settings.mysqlUrl(), settings.mysqlUser, settings.mysqlPassword)
                    : SqlCredentialStore.sqlite(new File(getDataFolder(), settings.sqliteFile));
        } catch (StoreException e) {
            getLogger().severe("Cannot open the passkey database: " + e.getMessage());
            return;
        }

        audit = new AuditLog(getLogger(), settings.auditFile ? new File(getDataFolder(), "audit.log") : null,
                settings.discordWebhook, settings.serverName, settings.webhookEvents,
                new java.util.function.Consumer<String>() {
                    @Override
                    public void accept(String line) {
                        alertStaff(line);
                    }
                });
        PasskeyService passkeys;
        try {
            passkeys = new PasskeyService(settings.rpId, settings.serverName, settings.origin,
                    store, getLogger(), audit);
        } catch (LinkageError e) {
            // first use of the bundled WebAuthn library: it is missing from the jar
            getLogger().severe("A library is missing from QrLogin's jar (" + e + "). The jar was not built by "
                    + "'mvn clean package' (which bundles the libraries). Install target/QrLogin-<version>.jar, "
                    + "not original-*.jar and not a jar exported by the IDE. QR login stays disabled.");
            audit.close();
            audit = null;
            return;
        }
        QrLoginAPI.init(passkeys);
        flow = new LoginFlow(this, settings, messages, qrMaps, bridge, passkeys, audit);
        commands = new PasskeyCommands(this, flow, passkeys, bridge, messages, audit);
        adminCommands = new AdminCommands(this, flow, passkeys, messages, audit);
        getServer().getPluginManager().registerEvents(new FlowListener(flow), this);

        AuthWebServer.Options o = new AuthWebServer.Options();
        o.host = settings.bindHost;
        o.port = settings.port;
        o.serverName = settings.serverName;
        o.allowedOrigin = settings.origin;
        o.trustForwardedFor = settings.trustForwardedFor;
        o.threads = settings.webThreads;
        o.tlsCert = settings.tlsCert;
        o.tlsKey = settings.tlsKey;
        web = new AuthWebServer(o, flow.webHandler(), messages, getLogger());
        try {
            web.start();
            getLogger().info("Login page on " + settings.bindHost + ":" + settings.port
                    + (web.isTls() ? " (HTTPS)" : " (HTTP, expects an HTTPS proxy in front)")
                    + ", public URL " + settings.publicUrl + ", login plugin: " + bridge.name());
        } catch (IOException e) {
            web = null;
            getLogger().severe("Could not start the login web server: " + e.getMessage());
            QrLoginAPI.init(null);
            flow.shutdown();
            flow = null;
        }
    }

    @Override
    public void onDisable() {
        QrLoginAPI.init(null);
        if (web != null) {
            web.stop();
        }
        if (flow != null) {
            flow.shutdown();
        }
        if (audit != null) {
            audit.close();
        }
        if (qrMaps != null) {
            qrMaps.shutdown();
        }
    }

    /** Failed logins and suspicious events go to staff with qrlogin.alerts (called from any thread). */
    private void alertStaff(String line) {
        String text = messages.get("alert", "line", line);
        for (Player p : Bukkit.getOnlinePlayers()) {
            if (p.hasPermission(ALERT_PERMISSION)) {
                Compat.reply(this, p, text);
            }
        }
    }

    // ----------------------------------------------------------------- commands

    /** Runs on the sender's thread (the region thread on Folia). */
    @Override
    public boolean onCommand(CommandSender sender, Command cmd, String label, String[] args) {
        String name = cmd.getName().toLowerCase(Locale.ROOT);
        String sub = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);

        if (sub.equals("help")) {
            HelpCommand.send(messages, sender);
            return true;
        }
        if (name.equals("passkeyadmin")) {
            return admin(sender, args);
        }
        if (name.equals("qrlogin") && (sub.equals("doctor") || sub.equals("reload"))) {
            if (!sender.hasPermission(ADMIN_PERMISSION)) {
                sender.sendMessage(messages.get("no-permission"));
            } else if (sub.equals("reload")) {
                reloadConfig();
                messages.reload();
                sender.sendMessage(messages.get("reload-done"));
            } else {
                doctor(sender);
            }
            return true;
        }

        if (!(sender instanceof Player)) {
            sender.sendMessage("Players only.");
            return true;
        }
        Player player = (Player) sender;
        if (flow == null) {
            player.sendMessage(messages.get("unavailable"));
            return true;
        }
        if (name.equals("qrlogin")) {
            flow.loginCommand(player);
        } else if (sub.equals("register")) {
            flow.registerCommand(player);
        } else if (sub.equals("list")) {
            commands.list(player);
        } else if (sub.equals("remove") && args.length >= 2) {
            commands.remove(player, args[1]);
        } else {
            player.sendMessage(messages.get("passkey-usage"));
        }
        return true;
    }

    private boolean admin(CommandSender sender, String[] args) {
        if (!sender.hasPermission(ADMIN_PERMISSION)) {
            sender.sendMessage(messages.get("no-permission"));
            return true;
        }
        if (adminCommands == null) {
            sender.sendMessage(messages.get("unavailable"));
            return true;
        }
        String sub = args.length == 0 ? "" : args[0].toLowerCase(Locale.ROOT);
        if (sub.equals("list") && args.length >= 2) {
            adminCommands.list(sender, args[1]);
        } else if (sub.equals("remove") && args.length >= 3) {
            adminCommands.remove(sender, args[1], args[2]);
        } else if (sub.equals("info") && args.length >= 2) {
            adminCommands.info(sender, args[1]);
        } else if (sub.equals("sessions")) {
            adminCommands.sessions(sender);
        } else if (sub.equals("cancel") && args.length >= 2) {
            adminCommands.cancel(sender, args[1]);
        } else if (sub.equals("stats")) {
            adminCommands.stats(sender);
        } else if (sub.equals("audit")) {
            adminCommands.audit(sender, args.length >= 2 ? args[1] : null);
        } else {
            sender.sendMessage(messages.get("admin-usage"));
        }
        return true;
    }

    /** Tab completion for all three commands; staff-only suggestions are hidden from other players. */
    @Override
    public List<String> onTabComplete(final CommandSender sender, Command cmd, String alias, String[] args) {
        return TabSuggestions.suggest(cmd.getName(), args, new TabSuggestions.Context() {
            @Override
            public boolean can(String permission) {
                return sender.hasPermission(permission);
            }

            @Override
            public List<String> onlinePlayerNames() {
                List<String> names = new ArrayList<String>();
                for (Player p : Bukkit.getOnlinePlayers()) {
                    names.add(p.getName());
                }
                return names;
            }
        });
    }

    private void doctor(CommandSender sender) {
        SelfCheck.Input in = new SelfCheck.Input();
        in.configured = settings.isConfigured();
        in.configProblem = settings.configProblem();
        in.publicUrl = settings.publicUrl;
        in.bindHost = settings.bindHost;
        in.port = settings.port;
        in.tls = web != null && web.isTls();
        in.loginPlugin = bridge == null ? null : bridge.name();
        in.store = store;
        in.webRunning = web != null;
        DoctorCommand.run(this, sender, messages, in);
    }
}
