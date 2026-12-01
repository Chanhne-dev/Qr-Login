package dev.chanhne.qrlogin.config;

import dev.chanhne.qrlogin.audit.Audit;

import org.bukkit.configuration.file.FileConfiguration;
import java.io.File;
import java.net.URI;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

/** Snapshot of config.yml. Texts live in {@link Messages}. */
public final class Settings {

    public final String publicUrl;
    public final String bindHost;
    public final int port;
    public final int webThreads;
    public final boolean trustForwardedFor;
    /** Certificate chain and PKCS#8 key for built-in HTTPS; both null when TLS is off. */
    public final File tlsCert;
    public final File tlsKey;
    public final String serverName;
    public final long ttlMillis;
    public final boolean loginOnJoin;
    public final boolean chatLink;

    public final String dbType;
    public final String sqliteFile;
    public final String mysqlHost;
    public final int mysqlPort;
    public final String mysqlName;
    public final String mysqlUser;
    public final String mysqlPassword;
    public final String mysqlParams;

    public final boolean auditFile;
    public final String discordWebhook;
    public final Set<Audit.Type> webhookEvents = EnumSet.noneOf(Audit.Type.class);

    /** Host of public-url: the WebAuthn relying party id. Null if public-url is unusable. */
    public final String rpId;
    /** scheme://host[:port] of public-url. Null if public-url is unusable. */
    public final String origin;

    public Settings(FileConfiguration cfg, File dataFolder) {
        String url = cfg.getString("web.public-url", "").trim();
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        this.publicUrl = url;
        this.bindHost = cfg.getString("web.bind-host", "127.0.0.1");
        this.port = cfg.getInt("web.port", 8765);
        this.webThreads = Math.max(2, cfg.getInt("web.threads", 8));
        this.trustForwardedFor = cfg.getBoolean("web.trust-forwarded-for", false);
        if (cfg.getBoolean("web.tls.enabled", false)) {
            this.tlsCert = resolve(dataFolder, cfg.getString("web.tls.cert-file", "tls/fullchain.pem"));
            this.tlsKey = resolve(dataFolder, cfg.getString("web.tls.key-file", "tls/privkey.pem"));
        } else {
            this.tlsCert = null;
            this.tlsKey = null;
        }
        this.serverName = cfg.getString("server-name", "Minecraft Server");
        this.ttlMillis = Math.max(15, cfg.getInt("session.ttl-seconds", 60)) * 1000L;
        this.loginOnJoin = cfg.getBoolean("login.on-join", true);
        this.chatLink = cfg.getBoolean("login.chat-link", true);

        this.dbType = cfg.getString("database.type", "sqlite").toLowerCase(Locale.ROOT);
        this.sqliteFile = cfg.getString("database.file", "passkeys.db");
        this.mysqlHost = cfg.getString("database.mysql.host", "localhost");
        this.mysqlPort = cfg.getInt("database.mysql.port", 3306);
        this.mysqlName = cfg.getString("database.mysql.name", "qrlogin");
        this.mysqlUser = cfg.getString("database.mysql.user", "");
        this.mysqlPassword = cfg.getString("database.mysql.password", "");
        this.mysqlParams = cfg.getString("database.mysql.params", "useUnicode=true&characterEncoding=utf8");

        this.auditFile = cfg.getBoolean("audit.file", true);
        this.discordWebhook = cfg.getString("audit.discord-webhook", "").trim();
        java.util.List<String> names = cfg.getStringList("audit.webhook-events");
        if (names != null) {
            for (String n : names) {
                try {
                    webhookEvents.add(Audit.Type.valueOf(n.trim().toUpperCase(Locale.ROOT)));
                } catch (IllegalArgumentException ignored) {
                    // unknown event name in the config: skip it
                }
            }
        }

        String host = null;
        String org = null;
        try {
            URI u = new URI(url);
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            String h = u.getHost() == null ? "" : u.getHost().toLowerCase(Locale.ROOT);
            // WebAuthn only works in a secure context: https, or http on localhost for testing
            boolean secure = "https".equals(scheme) || ("http".equals(scheme) && "localhost".equals(h));
            if (secure && !h.isEmpty()) {
                host = h;
                org = scheme + "://" + h + (u.getPort() == -1 ? "" : ":" + u.getPort());
            }
        } catch (Exception ignored) {
            // leave host/origin null: configProblem() reports it
        }
        this.rpId = host;
        this.origin = org;
    }

    private static File resolve(File dataFolder, String path) {
        File f = new File(path);
        return f.isAbsolute() ? f : new File(dataFolder, path);
    }

    /** False while public-url is empty, still the example value, or not https. */
    public boolean isConfigured() {
        return rpId != null && !publicUrl.contains("example.com");
    }

    /** Why {@link #isConfigured()} is false, for the doctor. */
    public String configProblem() {
        if (publicUrl.isEmpty()) {
            return "not set";
        }
        if (publicUrl.contains("example.com")) {
            return "still the example value";
        }
        if (rpId == null) {
            return "must be an https:// address with a domain name (http://localhost only for testing): " + publicUrl;
        }
        return null;
    }

    public int ttlSeconds() {
        return (int) (ttlMillis / 1000L);
    }

    public boolean isMysql() {
        return "mysql".equals(dbType);
    }

    public String mysqlUrl() {
        return "jdbc:mysql://" + mysqlHost + ":" + mysqlPort + "/" + mysqlName
                + (mysqlParams.isEmpty() ? "" : "?" + mysqlParams);
    }
}
