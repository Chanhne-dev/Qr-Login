package dev.chanhne.qrlogin.web;

import dev.chanhne.qrlogin.session.ApproveResult;
import dev.chanhne.qrlogin.session.AuthSession;
import dev.chanhne.qrlogin.session.StepResult;
import dev.chanhne.qrlogin.session.WebHandler;
import dev.chanhne.qrlogin.util.Json;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Embedded HTTP(S) server for the phone side.
 * <pre>
 *   GET  /s/{token}          login: passkey page; registration: code form
 *   POST /s/{token}          registration code -> passkey page
 *   POST /s/{token}/options  WebAuthn options (JSON)
 *   POST /s/{token}/finish   signed response (JSON)
 * </pre>
 * Plain HTTP is meant to sit behind the owner's HTTPS proxy / tunnel; with tls files set it serves
 * HTTPS itself and re-reads the certificate files when they change (renewals).
 */
public final class AuthWebServer {

    /** Settings for the server. */
    public static final class Options {
        public String host = "127.0.0.1";
        public int port = 8765;
        public String serverName = "";
        /** Public origin (e.g. https://login.mydomain.com); POSTs from any other Origin are refused. */
        public String allowedOrigin = "";
        public boolean trustForwardedFor;
        public int threads = 8;
        /** PEM certificate chain and PKCS#8 key; both null for plain HTTP. */
        public File tlsCert;
        public File tlsKey;
    }

    private static final Pattern ROUTE = Pattern.compile("^/s/([A-Za-z0-9_-]{22})(/options|/finish)?$");
    private static final int MAX_FORM_BYTES = 256;
    private static final int MAX_CREDENTIAL_BYTES = 32 * 1024;
    private static final int RATE_LIMIT_PER_MINUTE = 30;
    private static final long CERT_CHECK_HOURS = 6L;

    private final Options o;
    private final WebHandler handler;
    private final WebText text;
    private final WebPages pages;
    private final Logger log;

    private final SecureRandom random = new SecureRandom();
    private final Map<String, long[]> rate = new ConcurrentHashMap<String, long[]>(); // ip -> {windowStart, count}
    private HttpServer server;
    private ExecutorService executor;
    private ScheduledExecutorService certWatcher;
    private volatile long certStamp;
    private TlsContext tls;

    public AuthWebServer(Options options, WebHandler handler, WebText text, Logger log) {
        this.o = options;
        this.handler = handler;
        this.text = text;
        this.pages = new WebPages(text);
        this.log = log;
    }

    public boolean isTls() {
        return o.tlsCert != null && o.tlsKey != null;
    }

    public void start() throws IOException {
        InetSocketAddress address = new InetSocketAddress(o.host, o.port);
        if (isTls()) {
            try {
                tls = new TlsContext(o.tlsCert, o.tlsKey);
                HttpsServer https = HttpsServer.create(address, 0);
                https.setHttpsConfigurator(new HttpsConfigurator(tls.sslContext()));
                server = https;
                certStamp = stamp();
            } catch (IOException e) {
                throw e;
            } catch (Exception e) {
                throw new IOException("TLS setup failed: " + e.getMessage(), e);
            }
        } else {
            server = HttpServer.create(address, 0);
        }
        executor = Executors.newFixedThreadPool(Math.max(2, o.threads), daemon("QrLogin-Web"));
        server.setExecutor(executor);
        server.createContext("/s/", new HttpHandler() {
            @Override
            public void handle(HttpExchange ex) throws IOException {
                try {
                    route(ex);
                } catch (Exception e) {
                    sendHtml(ex, 500, pages.result(false, "web.err-server"), null);
                } finally {
                    ex.close();
                }
            }
        });
        server.start();
        if (isTls()) {
            certWatcher = Executors.newSingleThreadScheduledExecutor(daemon("QrLogin-Cert"));
            certWatcher.scheduleWithFixedDelay(new Runnable() {
                @Override
                public void run() {
                    if (stamp() != certStamp) {
                        reloadCertificates();
                    }
                }
            }, CERT_CHECK_HOURS, CERT_CHECK_HOURS, TimeUnit.HOURS);
        }
    }

    public void stop() {
        if (certWatcher != null) {
            certWatcher.shutdownNow();
        }
        if (server != null) {
            server.stop(0);
        }
        if (executor != null) {
            executor.shutdownNow();
        }
    }

    /** Re-reads the TLS files (after a renewal). New connections use the new certificate. */
    public boolean reloadCertificates() {
        if (tls == null) {
            return false;
        }
        try {
            tls.reload();
            certStamp = stamp();
            if (log != null) {
                log.info("TLS certificate reloaded.");
            }
            return true;
        } catch (Exception e) {
            if (log != null) {
                log.log(Level.WARNING, "TLS certificate reload failed, keeping the old one: " + e.getMessage());
            }
            return false;
        }
    }

    private long stamp() {
        return o.tlsCert.lastModified() * 31 + o.tlsKey.lastModified();
    }

    private static ThreadFactory daemon(final String name) {
        return new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, name);
                t.setDaemon(true);
                return t;
            }
        };
    }

    // ------------------------------------------------------------------ routing

    private void route(HttpExchange ex) throws IOException {
        if (!allowed(clientIp(ex))) {
            sendHtml(ex, 429, pages.result(false, "web.err-many-requests"), null);
            return;
        }
        Matcher m = ROUTE.matcher(ex.getRequestURI().getPath());
        if (!m.matches()) {
            sendHtml(ex, 404, pages.result(false, "web.err-invalid"), null);
            return;
        }
        String token = m.group(1);
        String sub = m.group(2);
        String method = ex.getRequestMethod();

        if ("GET".equals(method) && sub == null) {
            AuthSession s = handler.find(token);
            if (s == null) {
                sendHtml(ex, 410, pages.result(false, "web.err-expired"), null);
            } else if (s.type == AuthSession.Type.LOGIN) {
                sendCeremony(ex, s); // login: straight to the passkey prompt, no code
            } else {
                sendHtml(ex, 200, pages.confirm(o.serverName, s.playerName, s.type, null), null);
            }
            return;
        }
        if (!"POST".equals(method)) {
            ex.getResponseHeaders().set("Allow", sub == null ? "GET, POST" : "POST");
            sendHtml(ex, 405, pages.result(false, "web.err-method"), null);
            return;
        }
        if (!originAllowed(ex)) {
            String seen = ex.getRequestHeaders().getFirst("Origin");
            if (log != null) {
                log.warning("Refused a POST from Origin '" + seen + "' (expected '" + o.allowedOrigin
                        + "'). Open the login page through exactly web.public-url. Run /qrlogin doctor for help.");
            }
            sendHtml(ex, 403, pages.result(false, "web.err-refused"), null);
            return;
        }

        if (sub == null) {
            codeStep(ex, token);
        } else if ("/options".equals(sub)) {
            readBody(ex.getRequestBody(), MAX_FORM_BYTES);
            sendJson(ex, handler.begin(token));
        } else {
            String body = readBody(ex.getRequestBody(), MAX_CREDENTIAL_BYTES);
            if (body == null) {
                sendJson(ex, StepResult.error(413, "too-large"));
                return;
            }
            // the passkey is named after the device (User-Agent); a label sent by the client is ignored
            sendJson(ex, handler.finish(token, body, DeviceLabel.from(ex.getRequestHeaders().getFirst("User-Agent"))));
        }
    }

    private void codeStep(HttpExchange ex, String token) throws IOException {
        String body = readBody(ex.getRequestBody(), MAX_FORM_BYTES);
        String code = formValue(body == null ? "" : body, "code");
        ApproveResult r = handler.verifyCode(token, code);
        switch (r.status) {
            case OK:
                sendCeremony(ex, r.session);
                break;
            case BAD_CODE: {
                AuthSession s = handler.find(token);
                sendHtml(ex, 200, pages.confirm(o.serverName, s == null ? "" : s.playerName,
                        s == null ? AuthSession.Type.LOGIN : s.type, "web.wrong-code"), null);
                break;
            }
            case TOO_MANY_ATTEMPTS:
                sendHtml(ex, 403, pages.result(false, "web.err-too-many-codes"), null);
                break;
            case EXPIRED:
                sendHtml(ex, 410, pages.result(false, "web.err-expired"), null);
                break;
            default:
                sendHtml(ex, 404, pages.result(false, "web.err-invalid"), null);
        }
    }

    // ------------------------------------------------------------------ helpers

    /** The passkey page; its script runs under a fresh CSP nonce. */
    private void sendCeremony(HttpExchange ex, AuthSession s) throws IOException {
        byte[] raw = new byte[16];
        random.nextBytes(raw);
        String nonce = Base64.getEncoder().withoutPadding().encodeToString(raw);
        sendHtml(ex, 200, pages.ceremony(o.serverName, s.playerName, s.type, nonce), nonce);
    }

    private boolean originAllowed(HttpExchange ex) {
        String origin = ex.getRequestHeaders().getFirst("Origin");
        return origin == null || origin.equals(o.allowedOrigin);
    }

    private void sendHtml(HttpExchange ex, int status, String html, String scriptNonce) throws IOException {
        Headers h = ex.getResponseHeaders();
        h.set("Content-Type", "text/html; charset=utf-8");
        String csp = "default-src 'none'; style-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; "
                + "base-uri 'none'; frame-ancestors 'none'";
        if (scriptNonce != null) {
            csp += "; script-src 'nonce-" + scriptNonce + "'";
        }
        h.set("Content-Security-Policy", csp);
        write(ex, status, html);
    }

    private void sendJson(HttpExchange ex, StepResult r) throws IOException {
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.getResponseHeaders().set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        write(ex, r.status, render(r));
    }

    private String render(StepResult r) {
        if (r.json != null) {
            return r.json;
        }
        String message = Json.quote(text.t("web.step." + r.key));
        return r.ok ? "{\"ok\":true,\"message\":" + message + "}" : "{\"ok\":false,\"error\":" + message + "}";
    }

    private void write(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        Headers h = ex.getResponseHeaders();
        h.set("Cache-Control", "no-store");
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Referrer-Policy", "same-origin");
        ex.sendResponseHeaders(status, bytes.length);
        OutputStream os = ex.getResponseBody();
        os.write(bytes);
        os.close();
    }

    private String clientIp(HttpExchange ex) {
        if (o.trustForwardedFor) {
            String xff = ex.getRequestHeaders().getFirst("X-Forwarded-For");
            if (xff != null && !xff.trim().isEmpty()) {
                return xff.split(",")[0].trim();
            }
        }
        return ex.getRemoteAddress().getAddress().getHostAddress();
    }

    /** Fixed one-minute window per IP. */
    private boolean allowed(String ip) {
        long now = System.currentTimeMillis();
        if (rate.size() > 10000) {
            Iterator<long[]> it = rate.values().iterator();
            while (it.hasNext()) {
                if (now - it.next()[0] >= 60000L) {
                    it.remove(); // drop expired windows first
                }
            }
            if (rate.size() > 10000) {
                rate.clear();
            }
        }
        long[] w = rate.get(ip);
        if (w == null) {
            w = new long[]{now, 0};
            long[] prev = ((ConcurrentHashMap<String, long[]>) rate).putIfAbsent(ip, w);
            if (prev != null) {
                w = prev;
            }
        }
        synchronized (w) {
            if (now - w[0] >= 60000L) {
                w[0] = now;
                w[1] = 0;
            }
            return ++w[1] <= RATE_LIMIT_PER_MINUTE;
        }
    }

    /** @return the body, or null when it exceeds {@code max} bytes */
    private static String readBody(InputStream in, int max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int n;
        while ((n = in.read(buf)) != -1) {
            out.write(buf, 0, n);
            if (out.size() > max) {
                return null;
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static String formValue(String body, String key) {
        for (String pair : body.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0 && pair.substring(0, eq).equals(key)) {
                return pair.substring(eq + 1).trim();
            }
        }
        return "";
    }
}
