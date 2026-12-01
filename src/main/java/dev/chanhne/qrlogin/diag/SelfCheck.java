package dev.chanhne.qrlogin.diag;

import dev.chanhne.qrlogin.passkey.CredentialStore;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Self-diagnosis behind {@code /qrlogin doctor}. No Bukkit types. Probes a link that cannot exist:
 * a working setup answers 410 ("expired"), which proves the request reached this plugin.
 */
public final class SelfCheck {

    /** A made-up but well-formed token. */
    public static final String PROBE_TOKEN = "aaaaaaaaaaaaaaaaaaaaaa";

    public static final class Result {
        public final boolean ok;
        public final String text;

        Result(boolean ok, String text) {
            this.ok = ok;
            this.text = text;
        }
    }

    /** What to check; fields may be null/false for parts that did not start. */
    public static final class Input {
        public boolean configured;
        public String configProblem;
        public String publicUrl = "";
        public String bindHost = "127.0.0.1";
        public int port;
        public boolean tls;
        public String loginPlugin;          // null = none found
        public CredentialStore store;       // null = not opened
        public boolean webRunning;
    }

    private SelfCheck() {
    }

    public static List<Result> run(Input in) {
        List<Result> out = new ArrayList<Result>();
        out.add(in.configured
                ? new Result(true, "web.public-url is set: " + in.publicUrl)
                : new Result(false, "web.public-url: " + (in.configProblem == null ? "not set" : in.configProblem)));
        out.add(in.loginPlugin != null
                ? new Result(true, "Login plugin found: " + in.loginPlugin)
                : new Result(false, "No supported login plugin found (AuthMe). Passkeys cannot be registered without one."));
        out.add(checkDatabase(in.store));
        if (!in.webRunning) {
            out.add(new Result(false, "The login web server is not running (see the console at startup for the reason)."));
            return out;
        }
        String host = "0.0.0.0".equals(in.bindHost) ? "127.0.0.1" : in.bindHost;
        out.add(probe("Local web server " + host + ":" + in.port,
                (in.tls ? "https://" : "http://") + host + ":" + in.port + "/s/" + PROBE_TOKEN, true));
        if (in.configured) {
            out.add(probe("Public address " + in.publicUrl, in.publicUrl + "/s/" + PROBE_TOKEN, false));
        }
        return out;
    }

    static Result checkDatabase(CredentialStore store) {
        if (store == null) {
            return new Result(false, "Passkey database is not open (see the console at startup).");
        }
        try {
            store.hasAny(UUID.randomUUID());
            return new Result(true, "Passkey database is readable.");
        } catch (RuntimeException e) {
            return new Result(false, "Passkey database error: " + e.getMessage());
        }
    }

    /**
     * @param insecure skip certificate checks (only for the loopback probe of our own TLS port)
     */
    public static Result probe(String label, String url, boolean insecure) {
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL(url).openConnection();
            if (insecure && c instanceof HttpsURLConnection) {
                trustAll((HttpsURLConnection) c);
            }
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setRequestProperty("User-Agent", "QrLogin-doctor");
            int code = c.getResponseCode();
            if (code == 410) {
                return new Result(true, label + ": reached the plugin (HTTP 410, as expected).");
            }
            return new Result(false, label + ": HTTP " + code + ". " + hint(code));
        } catch (IOException e) {
            return new Result(false, label + ": " + e.getClass().getSimpleName() + ": " + e.getMessage()
                    + ". " + (insecure
                    ? "The web server does not answer on this port."
                    : "Players may still reach it; this machine could not (some hosts block calls to their own public address)."));
        } catch (Exception e) {
            return new Result(false, label + ": " + e.getMessage());
        } finally {
            if (c != null) {
                c.disconnect();
            }
        }
    }

    static String hint(int code) {
        if (code == 301 || code == 302 || code == 307 || code == 308) {
            return "It redirects. public-url must be the final address (https, no extra redirect).";
        }
        if (code == 404) {
            return "Something answered, but not this plugin: wrong host/port, or a proxy path rewrite.";
        }
        if (code == 403) {
            return "Blocked before reaching the plugin (firewall, WAF or Cloudflare rule).";
        }
        if (code == 502 || code == 503 || code == 504 || (code >= 520 && code <= 527)) {
            return "The proxy cannot reach the plugin: check the port, bind-host (0.0.0.0 on shared hosting) "
                    + "and the Cloudflare SSL mode / Origin Rule.";
        }
        return "Unexpected answer.";
    }

    private static void trustAll(HttpsURLConnection c) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, null);
        c.setSSLSocketFactory(ctx.getSocketFactory());
        c.setHostnameVerifier(new HostnameVerifier() {
            @Override
            public boolean verify(String hostname, SSLSession session) {
                return true;
            }
        });
    }
}
