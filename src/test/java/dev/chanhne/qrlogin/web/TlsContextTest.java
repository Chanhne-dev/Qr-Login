package dev.chanhne.qrlogin.web;

import dev.chanhne.qrlogin.diag.SelfCheck;
import dev.chanhne.qrlogin.session.ApproveResult;
import dev.chanhne.qrlogin.session.AuthSession;
import dev.chanhne.qrlogin.session.StepResult;
import dev.chanhne.qrlogin.session.WebHandler;
import dev.chanhne.qrlogin.testutil.TestTexts;

import org.junit.Test;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.File;
import java.io.InputStream;
import java.net.ServerSocket;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.logging.Logger;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class TlsContextTest {

    private static File resource(String name, File dir, String as) throws Exception {
        File out = new File(dir, as);
        try (InputStream in = TlsContextTest.class.getResourceAsStream("/tls/" + name)) {
            Files.copy(in, out.toPath(), StandardCopyOption.REPLACE_EXISTING);
        }
        return out;
    }

    private static String subjectOfServedCertificate(int port) throws Exception {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[]{new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) {
            }

            public void checkServerTrusted(X509Certificate[] c, String a) {
            }

            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, null);
        HttpsURLConnection c = (HttpsURLConnection) new URL("https://127.0.0.1:" + port + "/s/" + SelfCheck.PROBE_TOKEN).openConnection();
        c.setSSLSocketFactory(ctx.getSocketFactory());
        c.setHostnameVerifier(new HostnameVerifier() {
            public boolean verify(String h, SSLSession s) {
                return true;
            }
        });
        c.getResponseCode();
        Certificate[] certs = c.getServerCertificates();
        c.disconnect();
        return ((X509Certificate) certs[0]).getSubjectX500Principal().getName();
    }

    @Test
    public void loadsPkcs8KeyAndExplainsOtherFormats() throws Exception {
        File dir = Files.createTempDirectory("tls").toFile();
        File cert = resource("cert1.pem", dir, "cert.pem");
        new TlsContext(cert, resource("key1.pem", dir, "key.pem"));
        try {
            new TlsContext(cert, resource("key1-pkcs1-style.pem", dir, "old.pem"));
            fail("a PKCS#1 key must be refused with a hint");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("pkcs8"));
        }
    }

    @Test
    public void servesHttpsAndPicksUpARenewedCertificate() throws Exception {
        File dir = Files.createTempDirectory("tls").toFile();
        File cert = resource("cert1.pem", dir, "cert.pem");
        File key = resource("key1.pem", dir, "key.pem");
        int port;
        try (ServerSocket s = new ServerSocket(0)) {
            port = s.getLocalPort();
        }
        AuthWebServer.Options o = new AuthWebServer.Options();
        o.port = port;
        o.allowedOrigin = "https://localhost:" + port;
        o.tlsCert = cert;
        o.tlsKey = key;
        WebHandler none = new WebHandler() {
            public AuthSession find(String token) {
                return null;
            }

            public ApproveResult verifyCode(String token, String code) {
                return null;
            }

            public StepResult begin(String token) {
                return null;
            }

            public StepResult finish(String token, String json, String label) {
                return null;
            }
        };
        AuthWebServer web = new AuthWebServer(o, none, new TestTexts(), Logger.getLogger("tls-test"));
        web.start();
        try {
            assertTrue(web.isTls());
            assertTrue("HTTPS answers 410 for an unknown link",
                    SelfCheck.probe("tls", "https://127.0.0.1:" + port + "/s/" + SelfCheck.PROBE_TOKEN, true).ok);
            assertTrue(subjectOfServedCertificate(port).contains("localhost1"));

            resource("cert2.pem", dir, "cert.pem");   // "renewal": the files change on disk
            resource("key2.pem", dir, "key.pem");
            assertTrue(web.reloadCertificates());
            assertTrue("new connections get the renewed certificate", subjectOfServedCertificate(port).contains("localhost2"));

            Files.write(key.toPath(), "garbage".getBytes("UTF-8"));
            assertFalse("a broken renewal keeps the old certificate", web.reloadCertificates());
            assertTrue(subjectOfServedCertificate(port).contains("localhost2"));
        } finally {
            web.stop();
        }
    }

    @Test
    public void plainHttpServerReportsNoTls() {
        AuthWebServer web = new AuthWebServer(new AuthWebServer.Options(), null, new TestTexts(), null);
        assertFalse(web.isTls());
        assertFalse(web.reloadCertificates());
        assertEquals(false, web.isTls());
    }
}
