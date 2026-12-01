package dev.chanhne.qrlogin.audit;

import dev.chanhne.qrlogin.util.Json;

import java.io.File;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Console log + optional audit file + optional Discord webhook + optional staff alert.
 * File and webhook work happens on one background thread with a bounded queue
 * (events are dropped rather than slowing the server down).
 */
public final class AuditLog implements Audit {

    private static final long MAX_FILE_BYTES = 1000000L;
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final Logger log;
    private final File file;
    private final String webhook;
    private final String serverName;
    private final Set<Type> webhookTypes;
    private final Consumer<String> staffAlert;
    private final ThreadPoolExecutor io = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<Runnable>(200), new ThreadFactory() {
        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "QrLogin-Audit");
            t.setDaemon(true);
            return t;
        }
    }, new ThreadPoolExecutor.DiscardPolicy());

    /**
     * @param file         audit file, or null for none
     * @param webhookUrl   Discord webhook URL, or empty for none
     * @param staffAlert   called (on the calling thread) for failed logins and suspicious events; may be null
     */
    public AuditLog(Logger log, File file, String webhookUrl, String serverName,
                    Set<Type> webhookTypes, Consumer<String> staffAlert) {
        this.log = log;
        this.file = file;
        this.webhook = webhookUrl == null ? "" : webhookUrl.trim();
        this.serverName = serverName;
        this.webhookTypes = webhookTypes;
        this.staffAlert = staffAlert;
    }

    @Override
    public void event(final Type type, UUID uuid, String playerName, String detail) {
        final String line = LocalDateTime.now().format(TS) + " " + type + " "
                + (playerName == null ? "?" : playerName) + " (" + (uuid == null ? "?" : uuid) + ") " + detail;
        boolean bad = type == Type.LOGIN_FAILED || type == Type.REGISTER_FAILED || type == Type.SUSPICIOUS;
        log.log(bad ? Level.WARNING : Level.INFO, "[audit] " + line);
        if (staffAlert != null && (type == Type.LOGIN_FAILED || type == Type.SUSPICIOUS)) {
            try {
                staffAlert.accept(line);
            } catch (RuntimeException e) {
                log.log(Level.FINE, "staff alert failed", e);
            }
        }
        io.execute(new Runnable() {
            @Override
            public void run() {
                writeFile(line);
                if (!webhook.isEmpty() && webhookTypes.contains(type)) {
                    post(line);
                }
            }
        });
    }

    /** True when entries are written to a file (audit.file in config.yml). */
    public boolean hasFile() {
        return file != null;
    }

    /** The last {@code n} lines of the audit file (blocking file read: not for the main thread). */
    public List<String> tail(int n) {
        if (file == null || !file.exists()) {
            return Collections.emptyList();
        }
        try {
            List<String> all = Files.readAllLines(file.toPath(), StandardCharsets.UTF_8);
            return new ArrayList<String>(all.subList(Math.max(0, all.size() - n), all.size()));
        } catch (IOException e) {
            return Collections.emptyList();
        }
    }

    /** Waits briefly for queued work, then stops the background thread. */
    public void close() {
        io.shutdown();
        try {
            io.awaitTermination(3, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void writeFile(String line) {
        if (file == null) {
            return;
        }
        try {
            File dir = file.getParentFile();
            if (dir != null && !dir.exists()) {
                dir.mkdirs();
            }
            if (file.length() > MAX_FILE_BYTES) {
                File old = new File(file.getPath() + ".1");
                old.delete();
                file.renameTo(old);
            }
            Files.write(file.toPath(), (line + "\n").getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (Exception e) {
            log.log(Level.FINE, "audit file write failed", e);
        }
    }

    private void post(String line) {
        try {
            String text = serverName + ": " + line;
            if (text.length() > 1900) {
                text = text.substring(0, 1900);
            }
            String body = "{\"username\":\"QrLogin\",\"content\":" + Json.quote(text)
                    + ",\"allowed_mentions\":{\"parse\":[]}}";
            HttpURLConnection c = (HttpURLConnection) new URL(webhook).openConnection();
            c.setRequestMethod("POST");
            c.setConnectTimeout(5000);
            c.setReadTimeout(5000);
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            OutputStream os = c.getOutputStream();
            os.write(body.getBytes(StandardCharsets.UTF_8));
            os.close();
            c.getResponseCode();
            c.disconnect();
        } catch (Exception e) {
            log.log(Level.FINE, "audit webhook failed", e);
        }
    }
}
