package dev.chanhne.qrlogin.audit;

import com.sun.net.httpserver.HttpServer;
import org.junit.Test;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AuditLogTest {

    private final List<String> webhookBodies = Collections.synchronizedList(new ArrayList<String>());

    private HttpServer webhookServer() throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/hook", ex -> {
            InputStream in = ex.getRequestBody();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] b = new byte[512];
            int n;
            while ((n = in.read(b)) > 0) {
                out.write(b, 0, n);
            }
            webhookBodies.add(new String(out.toByteArray(), StandardCharsets.UTF_8));
            ex.sendResponseHeaders(204, -1);
            ex.close();
        });
        s.start();
        return s;
    }

    private static void waitFor(java.util.concurrent.Callable<Boolean> cond) throws Exception {
        for (int i = 0; i < 60 && !cond.call(); i++) {
            Thread.sleep(50);
        }
    }

    @Test
    public void writesFileSendsSelectedEventsToWebhookAndAlertsStaff() throws Exception {
        HttpServer server = webhookServer();
        File file = File.createTempFile("audit", ".log");
        final List<String> alerts = Collections.synchronizedList(new ArrayList<String>());
        Logger log = Logger.getLogger("audit-test");
        log.setLevel(Level.OFF);
        try {
            AuditLog audit = new AuditLog(log, file, "http://127.0.0.1:" + server.getAddress().getPort() + "/hook",
                    "My Server", EnumSet.of(Audit.Type.LOGIN_FAILED, Audit.Type.SUSPICIOUS), new Consumer<String>() {
                @Override
                public void accept(String line) {
                    alerts.add(line);
                }
            });
            UUID id = UUID.randomUUID();
            audit.event(Audit.Type.LOGIN_OK, id, "Steve", "passkey");
            audit.event(Audit.Type.LOGIN_FAILED, id, "Steve", "passkey not accepted");
            audit.event(Audit.Type.SUSPICIOUS, id, "Mal\"}\n<@everyone>", "x");
            waitFor(() -> webhookBodies.size() >= 2);
            audit.close();

            String text = new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
            assertTrue("every event is written to the file", text.contains("LOGIN_OK") && text.contains("LOGIN_FAILED")
                    && text.contains("SUSPICIOUS"));
            assertEquals("only the selected events reach the webhook", 2, webhookBodies.size());
            for (String body : webhookBodies) {
                assertTrue("mentions are disabled", body.contains("\"allowed_mentions\":{\"parse\":[]}"));
                assertFalse("body is valid JSON on one line", body.contains("\n"));
                assertTrue(body.contains("My Server"));
            }
            assertEquals("staff are alerted for failures and suspicious events only", 2, alerts.size());
        } finally {
            server.stop(0);
            file.delete();
        }
    }

    @Test
    public void tailReturnsTheLastLinesInOrder() throws Exception {
        File file = File.createTempFile("audit-tail", ".log");
        Logger log = Logger.getLogger("audit-tail");
        log.setLevel(Level.OFF);
        try {
            AuditLog audit = new AuditLog(log, file, "", "S", EnumSet.noneOf(Audit.Type.class), null);
            assertTrue(audit.hasFile());
            for (int i = 1; i <= 5; i++) {
                audit.event(Audit.Type.LOGIN_OK, UUID.randomUUID(), "Player" + i, "n" + i);
            }
            audit.close();
            List<String> last = audit.tail(3);
            assertEquals(3, last.size());
            assertTrue(last.get(0).contains("Player3") && last.get(1).contains("Player4") && last.get(2).contains("Player5"));
            assertEquals("asking for more than exists returns everything", 5, audit.tail(50).size());
        } finally {
            file.delete();
        }
    }

    @Test
    public void tailWithoutAFileIsEmpty() {
        Logger log = Logger.getLogger("audit-nofile");
        log.setLevel(Level.OFF);
        AuditLog audit = new AuditLog(log, null, "", "S", EnumSet.noneOf(Audit.Type.class), null);
        assertFalse(audit.hasFile());
        assertTrue(audit.tail(10).isEmpty());
        audit.close();
    }

    @Test
    public void unreachableWebhookDoesNotBreakAnything() throws Exception {
        Logger log = Logger.getLogger("audit-test2");
        log.setLevel(Level.OFF);
        AuditLog audit = new AuditLog(log, null, "http://127.0.0.1:1/none", "S",
                EnumSet.allOf(Audit.Type.class), null);
        audit.event(Audit.Type.LOGIN_FAILED, UUID.randomUUID(), "A", "x");
        audit.close();
    }
}
