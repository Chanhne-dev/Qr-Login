package dev.chanhne.qrlogin.diag;

import dev.chanhne.qrlogin.passkey.CredentialStore;
import dev.chanhne.qrlogin.passkey.StoreException;
import dev.chanhne.qrlogin.passkey.StoredCredential;

import com.sun.net.httpserver.HttpServer;
import org.junit.Test;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.UUID;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class SelfCheckTest {

    private static HttpServer server(final int status) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext("/", ex -> {
            ex.sendResponseHeaders(status, -1);
            ex.close();
        });
        s.start();
        return s;
    }

    private static String url(HttpServer s) {
        return "http://127.0.0.1:" + s.getAddress().getPort() + "/s/" + SelfCheck.PROBE_TOKEN;
    }

    @Test
    public void goneMeansTheRequestReachedThePlugin() throws Exception {
        HttpServer s = server(410);
        try {
            assertTrue(SelfCheck.probe("x", url(s), false).ok);
        } finally {
            s.stop(0);
        }
    }

    @Test
    public void otherAnswersAreReportedWithAHint() throws Exception {
        HttpServer s404 = server(404);
        HttpServer s502 = server(502);
        try {
            SelfCheck.Result a = SelfCheck.probe("x", url(s404), false);
            SelfCheck.Result b = SelfCheck.probe("x", url(s502), false);
            assertFalse(a.ok);
            assertTrue(a.text.contains("not this plugin"));
            assertFalse(b.ok);
            assertTrue(b.text.contains("bind-host"));
        } finally {
            s404.stop(0);
            s502.stop(0);
        }
    }

    @Test
    public void closedPortFails() {
        SelfCheck.Result r = SelfCheck.probe("x", "http://127.0.0.1:1/s/" + SelfCheck.PROBE_TOKEN, true);
        assertFalse(r.ok);
    }

    @Test
    public void databaseCheck() {
        assertFalse(SelfCheck.checkDatabase(null).ok);
        CredentialStore ok = new FakeStore(false);
        assertTrue(SelfCheck.checkDatabase(ok).ok);
        SelfCheck.Result bad = SelfCheck.checkDatabase(new FakeStore(true));
        assertFalse(bad.ok);
        assertTrue(bad.text.contains("boom"));
    }

    @Test
    public void notRunningWebServerStopsEarly() {
        SelfCheck.Input in = new SelfCheck.Input();
        in.configured = false;
        in.configProblem = "must be https";
        in.webRunning = false;
        List<SelfCheck.Result> results = SelfCheck.run(in);
        assertFalse(results.get(0).ok);
        assertTrue(results.get(0).text.contains("must be https"));
        assertFalse(results.get(results.size() - 1).ok);
        assertTrue(results.get(results.size() - 1).text.contains("not running"));
    }

    private static final class FakeStore implements CredentialStore {
        private final boolean fail;

        FakeStore(boolean fail) {
            this.fail = fail;
        }

        public List<StoredCredential> findByUuid(UUID uuid) {
            return null;
        }

        public StoredCredential findByCredentialId(String id) {
            return null;
        }

        public boolean add(StoredCredential c) {
            return true;
        }

        public void updateSignCount(String id, long n) {
        }

        public boolean remove(UUID uuid, String id) {
            return false;
        }

        public int removeAll(UUID uuid) {
            return 0;
        }

        public int countAccounts() {
            return 0;
        }

        public int countAll() {
            return 0;
        }

        public boolean hasAny(UUID uuid) {
            if (fail) {
                throw new StoreException("boom", null);
            }
            return false;
        }
    }
}
