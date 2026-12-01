package dev.chanhne.qrlogin.web;

import dev.chanhne.qrlogin.audit.Audit;
import dev.chanhne.qrlogin.passkey.CredentialStore;
import dev.chanhne.qrlogin.passkey.PasskeyException;
import dev.chanhne.qrlogin.passkey.PasskeyService;
import dev.chanhne.qrlogin.passkey.SqlCredentialStore;
import dev.chanhne.qrlogin.session.AuthSession;
import dev.chanhne.qrlogin.session.LoginCoordinator;
import dev.chanhne.qrlogin.session.PlayerGateway;
import dev.chanhne.qrlogin.session.SessionManager;
import dev.chanhne.qrlogin.testutil.TestTexts;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.Assume;
import org.junit.Test;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.logging.Level;
import java.util.logging.Logger;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Real HTTP server + the page's own JavaScript (run by Node with a software authenticator behind a
 * fake navigator.credentials). Skipped when Node 18+ is not installed.
 */
public class WebFlowE2ETest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private int port;
    private String base;
    private String origin;
    private File driver;
    private int xff = 1;

    private static boolean nodeAvailable() {
        try {
            Process p = new ProcessBuilder("node", "--version").redirectErrorStream(true).start();
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String v = r.readLine();
            p.waitFor();
            return v != null && v.startsWith("v") && Integer.parseInt(v.substring(1, v.indexOf('.'))) >= 18;
        } catch (Exception e) {
            return false;
        }
    }

    /** Plays the phone: returns the simulator's single RESULT line as JSON. */
    private JsonNode phone(String... args) throws Exception {
        List<String> cmd = new ArrayList<String>(Arrays.asList("node", driver.getPath(), "base=" + base,
                "origin=" + origin, "rpid=localhost", "xff=10.1.0." + (xff++)));
        cmd.addAll(Arrays.asList(args));
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
        String line;
        String result = null;
        StringBuilder other = new StringBuilder();
        while ((line = r.readLine()) != null) {
            if (line.startsWith("RESULT ")) {
                result = line.substring(7);
            } else {
                other.append(line).append('\n');
            }
        }
        p.waitFor();
        if (result == null) {
            fail("phone simulator produced no result: " + other);
        }
        return MAPPER.readTree(result);
    }

    private static boolean ok(JsonNode n) {
        return n.has("ok") && n.get("ok").asBoolean();
    }

    private static String credIdOf(File keyFile) throws Exception {
        return MAPPER.readTree(keyFile).get("credId").asText();
    }

    private String get(String token, String ip) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(base + "/s/" + token).openConnection();
        c.setRequestProperty("X-Forwarded-For", ip);
        InputStream in = c.getInputStream();
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[4096];
        int n;
        while ((n = in.read(b)) > 0) {
            out.write(b, 0, n);
        }
        return new String(out.toByteArray(), "UTF-8");
    }

    private static final class Gateway implements PlayerGateway {
        final Map<UUID, Boolean> loggedIn = new HashMap<UUID, Boolean>();
        final List<String> events = Collections.synchronizedList(new ArrayList<String>());

        public boolean isLoggedIn(UUID u) {
            return Boolean.TRUE.equals(loggedIn.get(u));
        }

        public void completeLogin(UUID u) {
            events.add("login:" + u);
        }

        public void completeRegistration(UUID u, String label) {
            events.add("reg:" + u + ":" + label);
        }
    }

    @Test
    public void passkeyFlowThroughTheRealPageScript() throws Exception {
        Assume.assumeTrue("Node 18+ is not installed: skipping the browser-script test", nodeAvailable());

        driver = File.createTempFile("driver", ".js");
        try (InputStream in = getClass().getResourceAsStream("/e2e/driver.js")) {
            Files.copy(in, driver.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        try (ServerSocket s = new ServerSocket(0)) {
            port = s.getLocalPort();
        }
        base = "http://127.0.0.1:" + port;
        origin = "http://localhost:" + port;

        final List<String> audit = Collections.synchronizedList(new ArrayList<String>());
        Audit capture = new Audit() {
            public void event(Type type, UUID uuid, String name, String detail) {
                audit.add(type.name());
            }
        };
        Logger quiet = Logger.getLogger("e2e");
        quiet.setLevel(Level.OFF);
        File db = File.createTempFile("e2e", ".db");
        db.delete();
        CredentialStore store = SqlCredentialStore.sqlite(db);
        PasskeyService passkeys = new PasskeyService("localhost", "Test", origin, store, quiet, capture);
        Gateway gw = new Gateway();
        SessionManager sessions = new SessionManager();
        LoginCoordinator co = new LoginCoordinator(passkeys, sessions, gw, 60000, capture);

        AuthWebServer.Options o = new AuthWebServer.Options();
        o.port = port;
        o.serverName = "My <b>Srv</b>";
        o.allowedOrigin = origin;
        o.trustForwardedFor = true; // the simulator sends a different X-Forwarded-For per run
        AuthWebServer web = new AuthWebServer(o, co, new TestTexts(), quiet);
        web.start();

        UUID steve = UUID.randomUUID();
        UUID alex = UUID.randomUUID();
        gw.loggedIn.put(steve, true);
        String key = File.createTempFile("steve", ".key").getPath();
        String attackerKey = File.createTempFile("attacker", ".key").getPath();
        new File(key).delete();
        new File(attackerKey).delete();
        try {
            // ---- registration
            try {
                co.startRegister(alex, "Alex", false);
                fail("registration must be refused for a player who is not logged in");
            } catch (PasskeyException e) {
                assertEquals(PasskeyException.Reason.NOT_LOGGED_IN, e.reason);
            }
            AuthSession r1 = co.startRegister(steve, "Steve", true);
            String wrongCode = "0000".equals(r1.code) ? "1111" : "0000";
            assertTrue("wrong code shows the form again", phone("token=" + r1.token, "code=" + wrongCode, "mode=codeonly")
                    .get("wrongCode").asBoolean());
            assertEquals("passkey step is refused before the code is entered", 403, phone("token=" + r1.token, "mode=nocode").get("status").asInt());
            assertEquals("cross-origin POST is refused", 403,
                    phone("token=" + r1.token, "code=" + r1.code, "mode=codeonly", "badorigin=https://evil.example").get("status").asInt());
            JsonNode reg = phone("token=" + r1.token, "code=" + r1.code, "keyfile=" + key);
            assertTrue("REGISTER through the real page script: " + reg, ok(reg));
            assertEquals(1, store.findByUuid(steve).size());
            assertEquals("the passkey is named after the device, not typed", "iPhone (Safari)", store.findByUuid(steve).get(0).label);
            assertTrue(gw.events.contains("reg:" + steve + ":iPhone (Safari)"));
            assertNull("used link cannot be reused", co.find(r1.token));

            // ---- login (no code)
            assertNull("no QR login for an account without a passkey", co.startLogin(alex, "Alex"));
            AuthSession l1 = co.startLogin(steve, "Steve");
            JsonNode login = phone("token=" + l1.token, "keyfile=" + key);
            assertTrue("LOGIN through the real page script: " + login, ok(login));
            assertTrue(gw.events.contains("login:" + steve));
            assertEquals(1, store.findByUuid(steve).get(0).signCount);
            AuthSession l2 = co.startLogin(steve, "Steve");
            assertTrue(ok(phone("token=" + l2.token, "keyfile=" + key)));
            assertEquals(2, store.findByUuid(steve).get(0).signCount);

            // ---- attacks
            int before = gw.events.size();
            AuthSession l3 = co.startLogin(steve, "Steve");
            assertFalse("another device cannot sign in", ok(phone("token=" + l3.token, "keyfile=" + attackerKey)));
            AuthSession l4 = co.startLogin(steve, "Steve");
            assertFalse("a foreign key forging the victim's credential id is rejected",
                    ok(phone("token=" + l4.token, "keyfile=" + attackerKey, "forgeid=" + credIdOf(new File(key)))));
            assertEquals("no attack produced a login", before, gw.events.size());

            // ---- the page
            AuthSession lp = co.startLogin(steve, "Steve");
            String loginPage = get(lp.token, "10.8.8.8");
            assertTrue("login link opens the passkey page", loginPage.contains("id=\"go\"") && !loginPage.contains("name=\"code\""));
            assertEquals("login options need no code", 200, phone("token=" + lp.token, "mode=nocode").get("status").asInt());
            AuthSession rg = co.startRegister(steve, "Steve", true);
            String regPage = get(rg.token, "10.8.8.9");
            assertTrue("registration still asks for the code", regPage.contains("name=\"code\"") && !regPage.contains("id=\"go\""));
            sessions.invalidate(rg);

            // ---- state changes mid-flow
            AuthSession r2 = co.startRegister(steve, "Steve", true);
            gw.loggedIn.put(steve, false);
            JsonNode lo = phone("token=" + r2.token, "code=" + r2.code, "keyfile=" + File.createTempFile("key", ".key").getPath(), "fresh=1");
            assertFalse("registration refused when the player is no longer logged in: " + lo, ok(lo));
            assertEquals(1, store.findByUuid(steve).size());
            gw.loggedIn.put(steve, true);

            // ---- code brute force (registration)
            AuthSession r3 = co.startRegister(steve, "Steve", true);
            String bad = "0000".equals(r3.code) ? "1111" : "0000";
            for (int i = 0; i < 3; i++) {
                phone("token=" + r3.token, "code=" + bad, "mode=codeonly");
            }
            assertFalse("3 wrong codes kill the session even for the right code",
                    ok(phone("token=" + r3.token, "code=" + r3.code, "keyfile=" + File.createTempFile("key", ".key").getPath(), "fresh=1")));

            // ---- page hardening
            AuthSession xs = sessions.create(UUID.randomUUID(), "<img src=x onerror=alert(1)>", AuthSession.Type.LOGIN, 60000);
            HttpURLConnection c = (HttpURLConnection) new URL(base + "/s/" + xs.token).openConnection();
            c.setRequestProperty("X-Forwarded-For", "10.9.9.9");
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            InputStream in = c.getInputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            String html = new String(bos.toByteArray(), "UTF-8");
            assertTrue("player name is HTML-escaped", !html.contains("<img src=x") && html.contains("&lt;img src=x"));
            assertEquals("DENY", c.getHeaderField("X-Frame-Options"));
            assertTrue(c.getHeaderField("Content-Security-Policy").contains("default-src 'none'"));
            assertEquals("same-origin", c.getHeaderField("Referrer-Policy"));

            // ---- limit
            for (int i = 0; i < 4; i++) {
                AuthSession x = co.startRegister(steve, "Steve", true);
                File k = File.createTempFile("key" + i, ".key");
                assertTrue("registration " + i, ok(phone("token=" + x.token, "code=" + x.code, "keyfile=" + k.getPath(), "fresh=1")));
            }
            try {
                co.startRegister(steve, "Steve", true);
                fail("limit of 5 passkeys not enforced");
            } catch (PasskeyException e) {
                assertEquals(PasskeyException.Reason.LIMIT, e.reason);
            }

            // ---- everything above was audited
            for (String expected : new String[]{"REGISTER_OK", "LOGIN_OK", "LOGIN_FAILED", "REGISTER_FAILED", "SUSPICIOUS"}) {
                assertTrue("audit has " + expected + " in " + audit, audit.contains(expected));
            }
        } finally {
            web.stop();
        }
    }
}
